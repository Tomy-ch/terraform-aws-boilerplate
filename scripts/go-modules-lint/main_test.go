package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
)

// editorconfig-checker-disable -- raw string の fixture は埋め込んだ YAML / シェルの字下げを持つ。撤回: fixture を外部ファイルへ移したとき

const goodModules = `name: Go modules
runs:
  using: composite
  steps:
    - id: paths
      shell: bash
      run: echo "modcache=$(go env GOMODCACHE)" >> "$GITHUB_OUTPUT"
    - id: restore
      uses: actions/cache/restore@abc
      with:
        path: ${{ steps.paths.outputs.modcache }}
        key: gomod-${{ hashFiles('scripts/go.sum') }}
    - shell: bash
      env:
        ATTEMPTS: "4"
      run: |
        for attempt in $(seq 1 "$ATTEMPTS"); do
          if go -C scripts mod download; then exit 0; fi
        done
        exit 1
    - shell: bash
      run: go -C scripts mod verify
    - if: inputs.cache == 'true' && steps.restore.outputs.cache-hit != 'true'
      uses: actions/cache/save@abc
      with:
        path: ${{ steps.paths.outputs.modcache }}
        key: gomod-${{ hashFiles('scripts/go.sum') }}
`

const goodSetupMise = `name: Setup mise
runs:
  using: composite
  steps:
    - shell: bash
      run: mise install $TOOLS
    - id: go
      shell: bash
      run: |
        case " ${TOOLS} " in
          *" go "*) echo "requested=true" >> "$GITHUB_OUTPUT" ;;
        esac
    - if: steps.go.outputs.requested == 'true'
      uses: ./.github/actions/go-modules
`

const goodWorkflow = `on: pull_request
jobs:
  lint:
    steps:
      - uses: actions/checkout@abc
      - uses: actions/setup-go@abc
      - uses: ./.github/actions/go-modules
        with:
          cache: "false"
      - run: make lint
  call:
    uses: ./.github/workflows/other.yaml
`

const baseTreeJob = `jobs:
  src:
    steps:
      - uses: actions/checkout@abc
        with:
          ref: ${{ github.event.pull_request.base.sha }}
      - uses: actions/setup-go@abc
      - env:
          ATTEMPTS: "4"
        run: |
          for attempt in $(seq 1 "$ATTEMPTS"); do
            if go -C scripts mod download; then exit 0; fi
          done
          exit 1
      - run: make src
`

// editorconfig-checker-enable

type fixture struct {
	workflows string
	setupMise string
	modules   string
}

func writeFixture(t *testing.T, workflow, setupMise, modules string) fixture {
	t.Helper()
	dir := t.TempDir()
	wf := filepath.Join(dir, "workflows")
	require.NoError(t, os.Mkdir(wf, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(wf, "ci.yaml"), []byte(workflow), 0o600))
	f := fixture{workflows: wf, setupMise: filepath.Join(dir, "setup-mise.yaml"), modules: filepath.Join(dir, "go-modules.yaml")}
	require.NoError(t, os.WriteFile(f.setupMise, []byte(setupMise), 0o600))
	require.NoError(t, os.WriteFile(f.modules, []byte(modules), 0o600))
	return f
}

func (f fixture) args() []string {
	return []string{"-workflows", f.workflows, "-setup-mise", f.setupMise, "-modules", f.modules}
}

func mustSteps(t *testing.T, src string) []step {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	seq, ok := actionSteps(doc.Content[0])
	require.True(t, ok)
	return parseSteps(seq)
}

func mustJob(t *testing.T, src, id string) []step {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ci.yaml")
	require.NoError(t, os.WriteFile(path, []byte(src), 0o600))
	jobs, err := readJobs(path)
	require.NoError(t, err)
	return jobs[id]
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("3つが揃っていれば対象の数を報告して通る", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.NoError(t, run(writeFixture(t, goodWorkflow, goodSetupMise, goodModules).args(), &out))
		assert.Contains(t, out.String(), "job 1 件")
	})

	t.Run("違反は ErrViolations で返し、出力に並べる", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		bad := strings.Replace(goodModules, "go -C scripts mod verify", "go -C scripts mod verify || true", 1)
		err := run(writeFixture(t, goodWorkflow, goodSetupMise, bad).args(), &out)
		require.ErrorIs(t, err, errViolations)
		assert.Contains(t, out.String(), "|| true")
	})

	// 退化した入力。何も見なかったことを合格と報告しない。
	t.Run("setup-go を使う job が無ければ errNoTarget", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		err := run(writeFixture(t, "jobs:\n  a:\n    steps:\n      - run: make x\n", goodSetupMise, goodModules).args(), &out)
		require.ErrorIs(t, err, errNoTarget)
	})

	t.Run("action を読めなければ errUnreadable", func(t *testing.T) {
		t.Parallel()
		f := writeFixture(t, goodWorkflow, goodSetupMise, goodModules)
		f.modules = filepath.Join(t.TempDir(), "missing.yaml")
		var out bytes.Buffer
		require.ErrorIs(t, run(f.args(), &out), errUnreadable)
	})

	t.Run("workflow のディレクトリを読めなければ errUnreadable", func(t *testing.T) {
		t.Parallel()
		f := writeFixture(t, goodWorkflow, goodSetupMise, goodModules)
		f.workflows = filepath.Join(t.TempDir(), "missing")
		var out bytes.Buffer
		require.ErrorIs(t, run(f.args(), &out), errUnreadable)
	})
}

func Test_actionSteps(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("name: x\n"), &doc))
	_, ok := actionSteps(doc.Content[0])
	assert.False(t, ok, "runs の無い action は steps を持たない")

	assert.Len(t, mustSteps(t, goodModules), 5)
}

func Test_readSteps(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "action.yaml")
	require.NoError(t, os.WriteFile(path, []byte("runs:\n  steps: {}\n"), 0o600))
	_, err := readSteps(path, actionSteps)
	require.ErrorIs(t, err, errUnreadable, "steps が一覧でなければ読めないとする")
}

func Test_readJobs(t *testing.T) {
	t.Parallel()

	t.Run("steps を持たない job は含めない", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "ci.yaml")
		require.NoError(t, os.WriteFile(path, []byte(goodWorkflow), 0o600))
		jobs, err := readJobs(path)
		require.NoError(t, err)
		assert.Equal(t, []string{"lint"}, sortedKeys(jobs))
	})

	t.Run("jobs が無ければ errUnreadable", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "ci.yaml")
		require.NoError(t, os.WriteFile(path, []byte("on: push\n"), 0o600))
		_, err := readJobs(path)
		require.ErrorIs(t, err, errUnreadable)
	})

	t.Run("steps が一覧でなければ errUnreadable", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "ci.yaml")
		require.NoError(t, os.WriteFile(path, []byte("jobs:\n  a:\n    steps: x\n"), 0o600))
		_, err := readJobs(path)
		require.ErrorIs(t, err, errUnreadable)
	})
}

func Test_readDoc(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"YAML として読めない": "a: [",
		"mapping でない":  "- a\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "x.yaml")
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			_, err := readDoc(path)
			require.ErrorIs(t, err, errUnreadable)
		})
	}
}

func Test_parseSteps(t *testing.T) {
	t.Parallel()

	steps := mustSteps(t, "runs:\n  steps:\n    - id: a\n      continue-on-error: true\n      with:\n        cache: \"false\"\n        nested: {x: 1}\n    - plain\n")
	require.Len(t, steps, 2)
	assert.Equal(t, "a", steps[0].id)
	assert.True(t, steps[0].continueOnError)
	assert.Equal(t, map[string]string{"cache": "false"}, steps[0].with, "scalar でない値は持たない")
	assert.Equal(t, step{line: steps[1].line}, steps[1], "mapping でない要素は空の step")
}

func Test_checkModulesAction(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		from, to string
		want     string
	}{
		"verify を || true で包む":       {"go -C scripts mod verify", "go -C scripts mod verify || true", "|| true"},
		"download で set +e":          {"for attempt", "set +e\n        for attempt", "set +e"},
		"download の fail-closed が無い": {"        exit 1\n", "", "すべて落ちたら"},
		"download に再試行の回数が無い":        {"ATTEMPTS: \"4\"", "TRIES: \"4\"", "すべて落ちたら"},
		"verify に別のコマンドを足す":          {"run: go -C scripts mod verify", "run: go -C scripts mod verify; true", "だけにします"},
		"continue-on-error を置く":      {"    - shell: bash\n      run: go -C scripts mod verify", "    - shell: bash\n      continue-on-error: true\n      run: go -C scripts mod verify", "continue-on-error"},
		"GITHUB_ENV へ書く":             {"$GITHUB_OUTPUT", "$GITHUB_ENV", "GITHUB_ENV"},
		"保存が外れたときに限られない":             {"inputs.cache == 'true' && steps.restore.outputs.cache-hit != 'true'", "inputs.cache == 'true'", "5つ目の step"},
		"key が go.sum を含まない":         {"key: gomod-${{ hashFiles('scripts/go.sum') }}\n    - shell", "key: gomod\n    - shell", "を含めます"},
		"保存の path が復元と違う":            {"        path: ${{ steps.paths.outputs.modcache }}\n        key: gomod-${{ hashFiles('scripts/go.sum') }}\n", "        path: /tmp\n        key: gomod-${{ hashFiles('scripts/go.sum') }}\n", "同じにします"},
		"許されない uses:":                {"actions/cache/save@abc", "actions/cache@abc", "uses: は"},
		"step が足りない":                 {"    - shell: bash\n      run: go -C scripts mod verify\n", "", "5 つです"},
		"復元の id が違う":                 {"id: restore", "id: other", "2つ目の step"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src := strings.Replace(goodModules, tc.from, tc.to, 1)
			require.NotEqual(t, goodModules, src, "置き換えが当たっていない")
			findings := checkModulesAction("m.yaml", mustSteps(t, src))
			require.NotEmpty(t, findings)
			assert.Contains(t, messages(findings), tc.want)
		})
	}

	t.Run("揃っていれば違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkModulesAction("m.yaml", mustSteps(t, goodModules)))
	})
}

func Test_checkSetupMise(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		from, to string
		want     string
	}{
		"go-modules を呼ばない":   {"    - if: steps.go.outputs.requested == 'true'\n      uses: ./.github/actions/go-modules\n", "", "呼び出しを持ちます"},
		"go を部分一致で探す":        {`*" go "*)`, `*go*)`, "呼び出しを持ちます"},
		"判定より前に呼ぶ":           {"    - id: go", "    - uses: ./.github/actions/go-modules\n    - id: go", "1つにします"},
		"if: が判定の出力でない":      {"if: steps.go.outputs.requested == 'true'", "if: always()", "if: は"},
		"cache を切る":          {"      uses: ./.github/actions/go-modules\n", "      uses: ./.github/actions/go-modules\n      with:\n        cache: \"false\"\n", "cache を切りません"},
		"mise install の前に判定": {"    - shell: bash\n      run: mise install $TOOLS\n", "", "呼び出しを持ちます"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src := strings.Replace(goodSetupMise, tc.from, tc.to, 1)
			require.NotEqual(t, goodSetupMise, src, "置き換えが当たっていない")
			findings := checkSetupMise("s.yaml", mustSteps(t, src))
			require.NotEmpty(t, findings)
			assert.Contains(t, messages(findings), tc.want)
		})
	}

	t.Run("揃っていれば違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkSetupMise("s.yaml", mustSteps(t, goodSetupMise)))
	})
}

func Test_checkJob(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		src, id string
		target  bool
		want    string
	}{
		"setup-go の後・make の前に呼ぶ":  {src: goodWorkflow, id: "lint", target: true},
		"setup-go を使わない job は対象外": {src: "jobs:\n  a:\n    steps:\n      - run: make a\n", id: "a"},
		"呼ばない":              {src: strings.Replace(goodWorkflow, "uses: ./.github/actions/go-modules", "uses: ./.github/actions/other", 1), id: "lint", target: true, want: "cache: \"false\" で呼びます"},
		"cache を切らずに呼ぶ":     {src: strings.Replace(goodWorkflow, `cache: "false"`, `cache: "true"`, 1), id: "lint", target: true, want: "cache: \"false\" で呼びます"},
		"make の後に呼ぶ":        {src: strings.Replace(goodWorkflow, "      - uses: ./.github/actions/go-modules\n        with:\n          cache: \"false\"\n      - run: make lint\n", "      - run: make lint\n      - uses: ./.github/actions/go-modules\n        with:\n          cache: \"false\"\n", 1), id: "lint", target: true, want: "cache: \"false\" で呼びます"},
		"setup-go の前に make": {src: "jobs:\n  a:\n    steps:\n      - run: make a\n      - uses: actions/setup-go@abc\n", id: "a", target: true, want: "より前に make"},
		"別の木を checkout して inline の download を持つ": {src: baseTreeJob, id: "src", target: true},
		"別の木を checkout して download を持たない":        {src: strings.Replace(baseTreeJob, "go -C scripts mod download", "true", 1), id: "src", target: true, want: "PR の木ではない"},
		"別の木の inline の download が || true で落ちない": {src: strings.Replace(baseTreeJob, "exit 1", "exit 1 || true", 1), id: "src", target: true, want: "PR の木ではない"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target, findings := checkJob("ci.yaml", tc.id, mustJob(t, tc.src, tc.id))
			assert.Equal(t, tc.target, target)
			if tc.want == "" {
				assert.Empty(t, findings)
				return
			}
			assert.Contains(t, messages(findings), tc.want)
		})
	}
}

func Test_checksOutOtherTree(t *testing.T) {
	t.Parallel()

	assert.True(t, checksOutOtherTree([]step{{uses: "actions/checkout@abc", with: map[string]string{"ref": "x"}}}))
	assert.False(t, checksOutOtherTree([]step{{uses: "actions/checkout@abc", with: map[string]string{"fetch-depth": "0"}}}))
	assert.False(t, checksOutOtherTree([]step{{uses: "other@abc", with: map[string]string{"ref": "x"}}}))
}

func Test_isMake(t *testing.T) {
	t.Parallel()

	assert.True(t, isMake("make lint RUNNER_MODE=host"))
	assert.True(t, isMake("echo a\nmake lint"))
	assert.False(t, isMake("echo make"))
	assert.False(t, isMake(""))
}

func Test_swallowFindings(t *testing.T) {
	t.Parallel()

	assert.Empty(t, swallowFindings("f", "s", step{run: "go -C scripts mod verify"}))
	assert.Len(t, swallowFindings("f", "s", step{run: "x || true", continueOnError: true}), 2)
}

func Test_swallows(t *testing.T) {
	t.Parallel()

	for _, run := range []string{"x || true", "x || :", "set +e", `echo a >> "$GITHUB_ENV"`, `echo /x >> "$GITHUB_PATH"`} {
		assert.True(t, swallows(run), run)
	}
	assert.False(t, swallows(`echo a >> "$GITHUB_OUTPUT"`))
}

func Test_lookup(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: 1\n"), &doc))
	k, v := lookup(doc.Content[0], "a")
	require.NotNil(t, k)
	assert.Equal(t, "1", v.Value)
	k, v = lookup(doc.Content[0], "b")
	assert.Nil(t, k)
	assert.Nil(t, v)
	k, _ = lookup(nil, "a")
	assert.Nil(t, k)
}

func Test_scalar(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: x\nb: [1]\n"), &doc))
	assert.Equal(t, "x", scalar(doc.Content[0], "a"))
	assert.Empty(t, scalar(doc.Content[0], "b"))
}

func Test_scalarMap(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("w:\n  a: x\n  b: [1]\nv: 1\n"), &doc))
	assert.Equal(t, map[string]string{"a": "x"}, scalarMap(doc.Content[0], "w"))
	assert.Empty(t, scalarMap(doc.Content[0], "v"))
}

func Test_sortedKeys(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"a", "b"}, sortedKeys(map[string][]step{"b": nil, "a": nil}))
}

func messages(findings []lintreport.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		b.WriteString(f.Message)
		b.WriteString("\n")
	}
	return b.String()
}
