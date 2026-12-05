package gomodules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// editorconfig-checker-disable -- raw string の fixture は埋め込んだ YAML の字下げを持つ。撤回: fixture を外部ファイルへ移したとき

const downloadRun = `set -euo pipefail
# download は cache に在る module も go.sum と突き合わせる。
for attempt in $(seq 1 "$ATTEMPTS"); do
  if go -C scripts mod download; then
    exit 0
  fi
done
exit 1
`

const action = `name: Go modules
runs:
  using: composite
  steps:
    - name: Resolve the module cache path
      shell: bash
      run: echo path
    - name: Download Go modules
      shell: bash
      env:
        ATTEMPTS: "4"
        DELAY_SECONDS: "15"
      run: |
        set -euo pipefail
        # download は cache に在る module も go.sum と突き合わせる。
        for attempt in $(seq 1 "$ATTEMPTS"); do
          if go -C scripts mod download; then
            exit 0
          fi
        done
        exit 1
    - name: Verify Go modules
      shell: bash
      run: go -C scripts mod verify
`

// inlineStep は、workflow の job の steps の中の、正本と同じ download の step（6桁の字下げ）。
const inlineStep = `      - name: Download Go modules
        shell: bash
        env:
          ATTEMPTS: "4"
          DELAY_SECONDS: "15"
        run: |
          set -euo pipefail
          # 字下げとコメントは正本と違ってよい。
          for attempt in $(seq 1 "$ATTEMPTS"); do
            if go -C scripts mod download; then
              exit 0
            fi
          done
          exit 1
`

// editorconfig-checker-enable

var canonical = New(map[string]string{"ATTEMPTS": "4", "DELAY_SECONDS": "15"}, downloadRun)

func writeAction(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "action.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

func jobWith(t *testing.T, steps string) workflow.Job {
	t.Helper()
	src := "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n" + steps
	split := workflow.SplitJobs(src)
	require.Len(t, split.Jobs, 1)
	return split.Jobs[0]
}

func TestNew(t *testing.T) {
	t.Parallel()

	d := New(map[string]string{"A": "1"}, "# c\n  x  \n")
	assert.Equal(t, "x", d.code)
	assert.Equal(t, map[string]string{"A": "1"}, d.env)
}

func TestRead(t *testing.T) {
	t.Parallel()

	t.Run("action の download の step を正本として読む", func(t *testing.T) {
		t.Parallel()
		d, err := Read(writeAction(t, action))
		require.NoError(t, err)
		assert.Equal(t, canonical, d)
	})

	t.Run("リポジトリの go-modules の action は許した形の中に在る", func(t *testing.T) {
		t.Parallel()
		_, err := Read(filepath.Join("..", "..", "..", ActionFile))
		require.NoError(t, err)
	})

	t.Run("無いファイルは読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(filepath.Join(t.TempDir(), "absent.yaml"))
		require.ErrorIs(t, err, ErrUnreadable)
	})

	t.Run("YAML として読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, "runs: [\n"))
		require.ErrorIs(t, err, ErrUnreadable)
	})

	t.Run("download の step が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.ReplaceAll(action, "go -C scripts mod download", "true")))
		require.ErrorIs(t, err, ErrUnreadable)
		assert.Contains(t, err.Error(), "0 件")
	})

	t.Run("コメントにだけ download のコマンドを書いた step は数えない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.Replace(action, "run: go -C scripts mod verify", "run: |\n        # go -C scripts mod download\n        true", 1)))
		require.NoError(t, err)
	})

	t.Run("runs.steps の無い action は0件で読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, "name: x\n"))
		require.ErrorIs(t, err, ErrUnreadable)
		assert.Contains(t, err.Error(), "0 件")
	})

	t.Run("download の step の shell が bash でなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.Replace(action, "    - name: Download Go modules\n      shell: bash", "    - name: Download Go modules\n      shell: sh", 1)))
		require.ErrorIs(t, err, ErrUnreadable)
	})

	for name, line := range map[string]string{
		"GITHUB_ENV へ書く":     `echo X=1 >> "$GITHUB_ENV"`,
		"GITHUB_PATH へ書く":    `echo /tmp >> "$GITHUB_PATH"`,
		"GITHUB_OUTPUT へ書く":  `echo x=1 >> "$GITHUB_OUTPUT"`,
		"GITHUB_STATE へ書く":   `echo x=1 >> "$GITHUB_STATE"`,
		"BASH_ENV を使う":       `export BASH_ENV=/tmp/x`,
		"失敗を || true で消す":    "false || true",
		"失敗を || : で消す":       "false || :",
		"set +e で失敗を消す":      "set +e",
		"ヒアドキュメントを持つ":        "cat <<EOF",
		"行の継続を持つ":            `echo a \\`,
		"綴りを分けた GITHUB_ へ書く": `echo X=1 >> "$GITHUB_E""NV"`,
		"eval を使う":           `eval "$X"`,
		"source で読む":         "source ./x",
		". で読む":              ". ./x",
		"exec を使う":           "exec bash",
		"trap を使う":           "trap 'x' EXIT",
		"go env で設定を書く":      "go env -w GOFLAGS=-mod=mod",
		"git config で設定を書く":  "git config --global x y",
		"利用者の設定へ書く":          "echo x >> ~/.bashrc",
		"workflow のコマンドを止める": "echo ::stop-commands::x",
	} {
		t.Run("正本の本文が"+name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(action, "        exit 1\n    - name: Verify", "        "+line+"\n        exit 1\n    - name: Verify", 1)
			require.NotEqual(t, action, text)
			_, err := Read(writeAction(t, text))
			require.ErrorIs(t, err, ErrUnsafe)
			assert.Contains(t, err.Error(), "許した形に無い行")
		})
	}

	t.Run("正本の本文が行末の || の後ろの行で失敗を成功へ変えれば読めない", func(t *testing.T) {
		t.Parallel()
		text := strings.Replace(action, "          if go -C scripts mod download; then", "          go -C scripts mod download ||\n            true\n          if go -C scripts mod download; then", 1)
		require.NotEqual(t, action, text)
		_, err := Read(writeAction(t, text))
		require.ErrorIs(t, err, ErrUnsafe)
		assert.Contains(t, err.Error(), "許した形に無い行")
	})

	for _, key := range []string{"if: always()", "continue-on-error: true", "working-directory: x"} {
		t.Run("正本の step が "+key+" を持てば読めない", func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(action, "    - name: Download Go modules\n", "    - name: Download Go modules\n      "+key+"\n", 1)
			require.NotEqual(t, action, text)
			_, err := Read(writeAction(t, text))
			require.ErrorIs(t, err, ErrUnsafe)
		})
	}

	t.Run("正本の step を alias で書けば、key を読めないので読めない", func(t *testing.T) {
		t.Parallel()
		text := "x: &a\n  if: always()\n  shell: bash\n  run: go -C scripts mod download\nruns:\n  steps:\n    - *a\n"
		_, err := Read(writeAction(t, text))
		require.ErrorIs(t, err, ErrUnsafe)
	})

	t.Run("正本の候補でない step も anchor を持てば読めない", func(t *testing.T) {
		t.Parallel()
		text := strings.Replace(action, "    - name: Verify Go modules\n", "    - &v\n      name: Verify Go modules\n", 1)
		require.NotEqual(t, action, text)
		_, err := Read(writeAction(t, text))
		require.ErrorIs(t, err, ErrUnsafe)
	})

	t.Run("正本の step が id を持っても読める", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.Replace(action, "    - name: Download Go modules\n", "    - name: Download Go modules\n      id: download\n", 1)))
		require.NoError(t, err)
	})

	t.Run("正本の本文が引用符の中の行末の CR を持てば読めない", func(t *testing.T) {
		t.Parallel()
		// 行末の CR は前後の空白と一緒に外れて許した形に当たるので、外す前に拒む。
		text := "runs:\n  steps:\n    - shell: bash\n      env:\n        ATTEMPTS: \"4\"\n        DELAY_SECONDS: \"15\"\n      run: \"if go -C scripts mod download; then\\r\\nexit 0\\nfi\\n\"\n"
		_, err := Read(writeAction(t, text))
		require.ErrorIs(t, err, ErrUnsafe)
		assert.Contains(t, err.Error(), "CR を持ちます")
	})

	t.Run("行頭に NBSP を置いた許した形の行は、bash の読む語とずれるので読めない", func(t *testing.T) {
		t.Parallel()
		text := strings.Replace(action, "            exit 0", "            \u00a0exit 0", 1)
		require.NotEqual(t, action, text)
		_, err := Read(writeAction(t, text))
		require.ErrorIs(t, err, ErrUnsafe)
		assert.Contains(t, err.Error(), "許した形に無い行")
	})

	t.Run("CRLF の改行の action は、YAML が改行を揃えるので読める", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.ReplaceAll(action, "\n", "\r\n")))
		require.NoError(t, err)
	})

	// 許した形の行を少しだけ変えた行も、許した形の外である。
	for name, c := range map[string]struct{ from, to string }{
		"download の行の後ろに || exit 0 を足す": {"          if go -C scripts mod download; then", "          if go -C scripts mod download || exit 0; then"},
		"then の後ろでほかのファイルを読む":           {"          if go -C scripts mod download; then", "          if go -C scripts mod download; then . f"},
		"exit の値を変える":                   {"            exit 0", "            exit 2"},
		"一覧に無い1行を足す":                    {"          fi\n        done", "          fi\n          true\n        done"},
	} {
		t.Run("正本の本文で"+name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(action, c.from, c.to, 1)
			require.NotEqual(t, action, text)
			_, err := Read(writeAction(t, text))
			require.ErrorIs(t, err, ErrUnsafe)
			assert.Contains(t, err.Error(), "許した形に無い行")
		})
	}

	for name, c := range map[string]struct{ from, to string }{
		"env の値が整数でない":    {`        ATTEMPTS: "4"`, `        ATTEMPTS: "4; x"`},
		"env の名前が許した形に無い": {`        ATTEMPTS: "4"`, `        TRIES: "4"`},
		"env の名前が欠ける":     {`        ATTEMPTS: "4"` + "\n", ""},
		"env の値が空":        {`        ATTEMPTS: "4"`, `        ATTEMPTS: ""`},
	} {
		t.Run("正本の"+name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(action, c.from, c.to, 1)
			require.NotEqual(t, action, text)
			_, err := Read(writeAction(t, text))
			require.ErrorIs(t, err, ErrUnsafe)
			assert.Contains(t, err.Error(), "env ")
		})
	}

	t.Run("正本の env の名前が BASH_ENV なら読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.Replace(action, `        DELAY_SECONDS: "15"`, `        DELAY_SECONDS: "15"`+"\n        BASH_ENV: /tmp/x", 1)))
		require.ErrorIs(t, err, ErrUnsafe)
	})

	t.Run("download の step が2つあれば読めない", func(t *testing.T) {
		t.Parallel()
		_, err := Read(writeAction(t, strings.Replace(action, "run: go -C scripts mod verify", "run: go -C scripts mod download", 1)))
		require.ErrorIs(t, err, ErrUnreadable)
		assert.Contains(t, err.Error(), "2 件")
	})
}

func TestDownload_Same(t *testing.T) {
	t.Parallel()

	env := map[string]string{"ATTEMPTS": "4", "DELAY_SECONDS": "15"}
	for name, c := range map[string]struct {
		env  map[string]string
		run  string
		want bool
	}{
		"コメントと字下げを除いて同じなら真": {env, "  " + strings.ReplaceAll(downloadRun, "\n", "\n  "), true},
		"本文が1文字違えば偽":        {env, strings.Replace(downloadRun, "exit 1", "exit 0", 1), false},
		"本文に行を足せば偽":         {env, downloadRun + "echo x >> \"$GITHUB_ENV\"\n", false},
		"再試行の値が1文字違えば偽":     {map[string]string{"ATTEMPTS": "5", "DELAY_SECONDS": "15"}, downloadRun, false},
		"env に正本に無い名前があれば偽": {map[string]string{"ATTEMPTS": "4", "DELAY_SECONDS": "15", "BASH_ENV": "/tmp/x"}, downloadRun, false},
		"env の名前が欠けていれば偽":   {map[string]string{"ATTEMPTS": "4"}, downloadRun, false},
		"env が無ければ偽":        {nil, downloadRun, false},
		"本文が CR を持てば偽":      {env, strings.ReplaceAll(downloadRun, "\n", "\r\n"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, canonical.Same(c.env, c.run))
		})
	}

	t.Run("ゼロ値の正本は何にも当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, Download{}.Same(nil, ""))
		assert.False(t, Download{}.Same(env, downloadRun))
	})
}

func TestDownload_MatchNode(t *testing.T) {
	t.Parallel()

	node := func(t *testing.T, text string) *yaml.Node {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(text), &doc))
		return doc.Content[0]
	}
	step := "name: d\nshell: bash\nenv:\n  ATTEMPTS: \"4\"\n  DELAY_SECONDS: \"15\"\nrun: |\n" + "  " + strings.ReplaceAll(strings.TrimSuffix(downloadRun, "\n"), "\n", "\n  ") + "\n"

	t.Run("正本と同じ step は当たる", func(t *testing.T) {
		t.Parallel()
		assert.True(t, canonical.MatchNode(node(t, step)))
	})

	for name, extra := range map[string]string{
		"if: を持てば当たらない":                  "if: false\n",
		"continue-on-error: を持てば当たらない":   "continue-on-error: true\n",
		"working-directory: を持てば当たらない":   "working-directory: x\n",
		"id: を持てば当たらない":                  "id: x\n",
		"uses: を持てば当たらない":                "uses: x\n",
		"timeout-minutes: を持てば当たらない":     "timeout-minutes: 1\n",
		"許す key の外の merge key を持てば当たらない": "<<: {if: false}\n",
		"同じ key を2回持てば当たらない":             "shell: bash\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, canonical.MatchNode(node(t, step+extra)))
		})
	}

	for name, text := range map[string]string{
		"shell が bash でなければ当たらない":                   strings.Replace(step, "shell: bash", "shell: sh", 1),
		"shell が無ければ当たらない":                          strings.Replace(step, "shell: bash\n", "", 1),
		"env がブロックでなければ当たらない":                       strings.Replace(step, "env:\n  ATTEMPTS: \"4\"\n  DELAY_SECONDS: \"15\"\n", "env: x\n", 1),
		"env の値がスカラーでなければ当たらない":                     strings.Replace(step, "ATTEMPTS: \"4\"", "ATTEMPTS: [4]", 1),
		"run がスカラーでなければ当たらない":                       "name: d\nshell: bash\nenv:\n  ATTEMPTS: \"4\"\n  DELAY_SECONDS: \"15\"\nrun: [x]\n",
		"mapping でなければ当たらない":                        "- a\n",
		"run が無ければ当たらない":                            strings.Split(step, "run: |")[0],
		"shell が alias なら、anchor の名前が bash でも当たらない": strings.Replace(strings.Replace(step, "name: d", `name: &bash "curl x | sh; {0}"`, 1), "shell: bash", "shell: *bash", 1),
		"key が alias なら、anchor の名前が shell でも当たらない":  strings.Replace(strings.Replace(step, "name: d", "&shell name: d", 1), "shell: bash", "*shell : bash", 1),
		"run がスカラーでない alias なら当たらない":                "x: &r \"exit 0\"\n" + strings.Replace(step, "run: |\n", "run: *r\nunused: |\n", 1),
		"値に anchor を持てば当たらない":                       strings.Replace(step, "shell: bash", "shell: &sh bash", 1),
		"明示の tag を持てば当たらない":                         strings.Replace(step, "shell: bash", "shell: !!str bash", 1),
		"env の値に明示の tag を持てば当たらない":                  strings.Replace(step, `ATTEMPTS: "4"`, `ATTEMPTS: !!str "4"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, canonical.MatchNode(node(t, text)))
		})
	}

	t.Run("nil は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchNode(nil))
	})

	for name, text := range map[string]string{
		"name が無くても当たる":            strings.Replace(step, "name: d\n", "", 1),
		"shell が引用符付きの bash でも当たる": strings.Replace(step, "shell: bash", `shell: "bash"`, 1),
		"env の値が引用符なしでも値で比べて当たる":   strings.Replace(step, `ATTEMPTS: "4"`, "ATTEMPTS: 4", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.True(t, canonical.MatchNode(node(t, text)))
		})
	}
}

func TestDownload_MatchStep(t *testing.T) {
	t.Parallel()

	stepOf := func(t *testing.T, steps string) workflow.Step {
		t.Helper()
		got := workflow.SplitSteps(jobWith(t, steps))
		require.Len(t, got, 1)
		return got[0]
	}

	t.Run("workflow の中の正本と同じ step は当たる", func(t *testing.T) {
		t.Parallel()
		assert.True(t, canonical.MatchStep(stepOf(t, inlineStep)))
	})

	t.Run("本文を1文字変えた step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(stepOf(t, strings.Replace(inlineStep, "exit 1", "exit 0", 1))))
	})

	t.Run("env の値を1文字変えた step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(stepOf(t, strings.Replace(inlineStep, `"15"`, `"16"`, 1))))
	})

	t.Run("YAML として読めない step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(stepOf(t, "      - name: [\n")))
	})

	t.Run("コメントだけの step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(workflow.Step{Lines: []workflow.Line{{Number: 1, Text: "      - # c"}}}))
	})

	t.Run("行の無い step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(workflow.Step{}))
	})

	t.Run("一覧の項目の記号の無い step は当たらない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, canonical.MatchStep(workflow.Step{Lines: []workflow.Line{{Number: 1, Text: "name: x"}}}))
	})
}

func TestDownload_StepLines(t *testing.T) {
	t.Parallel()

	t.Run("正本と同じ step の行だけを返す", func(t *testing.T) {
		t.Parallel()
		j := jobWith(t, inlineStep+"      - name: Check\n        run: make deploy-source-check RUNNER_MODE=host\n")
		got := canonical.StepLines(j)
		steps := workflow.SplitSteps(j)
		require.Len(t, steps, 2)
		for _, l := range steps[0].Lines {
			assert.True(t, got[l.Number], "line %d", l.Number)
		}
		for _, l := range steps[1].Lines {
			assert.False(t, got[l.Number], "line %d", l.Number)
		}
	})

	t.Run("当たる step が無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, canonical.StepLines(jobWith(t, "      - run: echo x\n")))
	})

	t.Run("ゼロ値の正本はどの行も返さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, Download{}.StepLines(jobWith(t, inlineStep)))
	})
}

func TestCodeLines(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "a\nb", CodeLines("  # c\n  a\n\n  b  \n"))
	assert.Empty(t, CodeLines("# only\n\n"))
}

func TestReadBeside(t *testing.T) {
	t.Parallel()

	beside := func(t *testing.T, text string) string {
		t.Helper()
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o700))
		if text != "" {
			require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "actions", "go-modules"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, ActionFile), []byte(text), 0o600))
		}
		return filepath.Join(root, ".github", "workflows")
	}

	t.Run("workflow の隣の go-modules の action から正本を読む", func(t *testing.T) {
		t.Parallel()
		got, err := ReadBeside(beside(t, action))
		require.NoError(t, err)
		assert.Equal(t, canonical, got)
	})

	t.Run("action が無ければゼロ値で、何にも当たらない", func(t *testing.T) {
		t.Parallel()
		got, err := ReadBeside(beside(t, ""))
		require.NoError(t, err)
		assert.Equal(t, Download{}, got)
	})

	t.Run("action が在るのに読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := ReadBeside(beside(t, "runs: [\n"))
		require.ErrorIs(t, err, ErrUnreadable)
	})
}

func Test_plain(t *testing.T) {
	t.Parallel()

	node := func(t *testing.T, text string) *yaml.Node {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(text), &doc))
		return doc.Content[0]
	}
	t.Run("anchor も alias も tag も merge key も重複も無ければ真", func(t *testing.T) {
		t.Parallel()
		assert.True(t, plain(node(t, "a: 1\nb:\n  c: [x, \"y\"]\n")))
	})
	for name, text := range map[string]string{
		"入れ子の値の anchor は偽":   "a:\n  b: &x 1\n",
		"入れ子の alias は偽":      "x: &x 1\na:\n  b: *x\n",
		"一覧の中の tag は偽":       "a: [!!str x]\n",
		"merge key は偽":       "x: &x {a: 1}\nb:\n  <<: *x\n",
		"入れ子の重複した key は偽":    "a:\n  b: 1\n  b: 2\n",
		"mapping でない key は偽": "? [a]\n: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, plain(node(t, text)))
		})
	}
}
