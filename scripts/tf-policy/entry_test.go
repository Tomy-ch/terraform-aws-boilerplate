package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	buildAndRun = `sh -c 'set -eu; mkdir -p tmp/bin; go -C scripts build -o "$PWD/tmp/bin/tf-policy" ./tf-policy; exec "./tmp/bin/tf-policy" `
	shardDryRun = buildAndRun + `rego-check -policy conftest/plan'
mkdir -p tmp/tf-policy
conftest --version > tmp/tf-policy/conftest-version.txt
opa version > tmp/tf-policy/opa-version.txt
` + buildAndRun + `opa-parity -conftest tmp/tf-policy/conftest-version.txt -opa tmp/tf-policy/opa-version.txt'
` + buildAndRun + `rego-shard -policy conftest/plan -shard 1/1 -out tmp/tf-policy/run.txt'
mkdir -p tmp/tf-policy/reports
opa test conftest/plan conftest/hcl/layer/decl.json -f json --timeout 60s \
		--run "$(cat tmp/tf-policy/run.txt)" > tmp/tf-policy/reports/verify-1-of-1.json
`
	verifyDryRun = buildAndRun + `verify-result -policy conftest/plan -report-dir tmp/tf-policy/reports'
`
)

func Test_dryRunCommands(t *testing.T) {
	t.Parallel()

	t.Run("行末の \\ でつなぎ、空白を詰め、空行を落とす", func(t *testing.T) {
		t.Parallel()
		got := dryRunCommands("a  b \\\n\t\tc\n\nd\n")
		assert.Equal(t, []string{"a b c", "d"}, got)
	})

	t.Run("最後の行が改行で終わらなくても拾う", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"a", "b"}, dryRunCommands("a\nb"))
	})

	t.Run("行末の \\ で終わる出力も、つないだ分を落とさない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"a"}, dryRunCommands("a \\"))
	})
}

func Test_disallowedCommands(t *testing.T) {
	t.Parallel()

	t.Run("Rego の入口の実際の形はどれも許す", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, disallowedCommands(dryRunCommands(shardDryRun+verifyDryRun)))
	})

	for name, cmd := range map[string]string{
		"terraform を直に起動する":                 "terraform -chdir=usecases/a init",
		"tf-init の前提（tf-gates init）":        `sh -c 'set -eu; mkdir -p tmp/bin; go -C scripts build -o "$PWD/tmp/bin/tf-gates" ./tf-gates; exec "./tmp/bin/tf-gates" init -base "."'`,
		"tf-init の前提（plugin の cache の置き場）":  `mkdir -p "$TF_PLUGIN_CACHE_DIR"`,
		"ラッパーの script を挟む":                  "./scripts/run.sh plan",
		"env を挟んで起動する":                      "env terraform plan",
		"tf-policy の plan（terraform を起動する）": buildAndRun + `plan -base . -data d -out tmp/x'`,
		"許した形の後ろに別のコマンドをつなぐ":                "mkdir -p tmp/x; terraform init",
		"許した sh -c の中に別のコマンドをつなぐ":           buildAndRun + `rego-check -policy conftest/plan; terraform init'`,
		"opa test の選択式の置き場を tmp/ の外にする":     `opa test conftest/plan --run "$(cat /etc/passwd)" > tmp/a`,
		"展開されない変数で起動する（解釈できない）":             "$(OPA_BIN) test conftest/plan",
		"eval で組み立てたコマンド（解釈できない）":           `eval "$CMD"`,
		"tmp/ の外へ書く":                        "mkdir -p /usr/local/x",
	} {
		t.Run(name+"は許さない", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{dryRunCommands(cmd)[0]}, disallowedCommands(dryRunCommands(cmd)))
		})
	}
}

func Test_runEntryCheck(t *testing.T) {
	t.Parallel()

	entries := func(t *testing.T, files map[string]string) []string {
		t.Helper()
		return []string{"-dir", tree(t, files)}
	}

	t.Run("2つの入口が許した形だけを起動すれば成功する", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		require.NoError(t, runEntryCheck(entries(t, map[string]string{"policy-rego-shard.txt": shardDryRun, "policy-rego-verify.txt": verifyDryRun}), &w))
		assert.Equal(t, "✅ Rego の入口 2 つが、許した形のコマンドだけを起動することを確認しました\n", w.String())
	})

	t.Run("前提に tf-init を足した入口は、足したコマンドを名指して errFailed", func(t *testing.T) {
		t.Parallel()
		withInit := "mkdir -p \"$TF_PLUGIN_CACHE_DIR\"\n" + shardDryRun
		var w bytes.Buffer
		err := runEntryCheck(entries(t, map[string]string{"policy-rego-shard.txt": withInit, "policy-rego-verify.txt": verifyDryRun}), &w)
		require.ErrorIs(t, err, errFailed)
		assert.Equal(t, "  policy-rego-shard が許していないコマンドを起動します: mkdir -p \"$TF_PLUGIN_CACHE_DIR\"\n", w.String())
	})

	t.Run("コマンドが0件の入口は errNoInput", func(t *testing.T) {
		t.Parallel()
		err := runEntryCheck(entries(t, map[string]string{"policy-rego-shard.txt": shardDryRun, "policy-rego-verify.txt": "\n"}), &bytes.Buffer{})
		require.ErrorIs(t, err, errNoInput)
	})

	t.Run("入口の dry-run が欠ければ errRead", func(t *testing.T) {
		t.Parallel()
		err := runEntryCheck(entries(t, map[string]string{"policy-rego-shard.txt": shardDryRun}), &bytes.Buffer{})
		require.ErrorIs(t, err, errRead)
	})

	t.Run("宣言に無い入口の dry-run があれば errRead", func(t *testing.T) {
		t.Parallel()
		err := runEntryCheck(entries(t, map[string]string{"policy-rego-shard.txt": shardDryRun, "policy-rego-verify.txt": verifyDryRun, "tf-init.txt": "x"}), &bytes.Buffer{})
		require.ErrorIs(t, err, errRead)
	})

	t.Run("置き場が無ければ errRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runEntryCheck([]string{"-dir", t.TempDir() + "/none"}, &bytes.Buffer{}), errRead)
	})

	t.Run("引数が欠ければ errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runEntryCheck(nil, &bytes.Buffer{}), errUsage)
	})
}

func Test_regoSubcommands(t *testing.T) {
	t.Parallel()

	// Rego の入口は、terraform を走らせないことを根拠に tf-job-lint の対象から外れる。許したサブコマンドが道具を
	// 起動するようになれば、その根拠が崩れる。
	t.Run("Rego の入口が起動してよいサブコマンドは、どれも道具を起動しない", func(t *testing.T) {
		t.Parallel()
		policy := tree(t, map[string]string{"p.rego": policyOK, "p_test.rego": policyTestOK, "verify.json": "[]",
			"conftest.txt": "Conftest: 0.1.0\nOPA: 1.0.0\n", "opa.txt": "Version: 1.0.0\n"})
		args := map[string][]string{
			"rego-check":    {"-policy", policy},
			"opa-parity":    {"-conftest", policy + "/conftest.txt", "-opa", policy + "/opa.txt"},
			"rego-shard":    {"-policy", policy, "-shard", "1/1", "-out", t.TempDir() + "/run.txt"},
			"verify-result": {"-policy", policy, "-report", policy + "/verify.json"},
		}
		require.Len(t, args, len(regoSubcommands))
		for _, sub := range regoSubcommands {
			tool, calls := fakeTool(t)
			_ = run(append([]string{sub}, args[sub]...), &bytes.Buffer{}, tool, t.TempDir())
			assert.Empty(t, calls(), "%s が道具を起動した", sub)
		}
	})
}
