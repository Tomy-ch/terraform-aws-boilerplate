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
		"if: を持てば当たらない":                "if: false\n",
		"continue-on-error: を持てば当たらない": "continue-on-error: true\n",
		"working-directory: を持てば当たらない": "working-directory: x\n",
		"id: を持てば当たらない":                "id: x\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, canonical.MatchNode(node(t, step+extra)))
		})
	}

	for name, text := range map[string]string{
		"shell が bash でなければ当たらない": strings.Replace(step, "shell: bash", "shell: sh", 1),
		"shell が無ければ当たらない":        strings.Replace(step, "shell: bash\n", "", 1),
		"env がブロックでなければ当たらない":     strings.Replace(step, "env:\n  ATTEMPTS: \"4\"\n  DELAY_SECONDS: \"15\"\n", "env: x\n", 1),
		"env の値がスカラーでなければ当たらない":   strings.Replace(step, "ATTEMPTS: \"4\"", "ATTEMPTS: [4]", 1),
		"run がスカラーでなければ当たらない":     "name: d\nshell: bash\nenv:\n  ATTEMPTS: \"4\"\n  DELAY_SECONDS: \"15\"\nrun: [x]\n",
		"mapping でなければ当たらない":      "- a\n",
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
