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
      if: inputs.cache == 'true'
      uses: actions/cache/restore@abc
      with:
        path: ${{ steps.paths.outputs.modcache }}
        key: gomod-${{ hashFiles('scripts/go.sum') }}
    - shell: bash
      env:
        ATTEMPTS: "4"
        DELAY_SECONDS: "15"
      run: |
        # 本文のコメントは比べない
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
        requested=false
        for t in $TOOLS; do [ "$t" != go ] || requested=true; done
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
          DELAY_SECONDS: "15"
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

// writeFixture は、workflows に name → 本文の workflow を置いた fixture を建てます。
func writeFixture(t *testing.T, workflows map[string]string, setupMise, modules string) fixture {
	t.Helper()
	dir := t.TempDir()
	wf := filepath.Join(dir, "workflows")
	require.NoError(t, os.Mkdir(wf, 0o700))
	for name, body := range workflows {
		require.NoError(t, os.WriteFile(filepath.Join(wf, name), []byte(body), 0o600))
	}
	f := fixture{workflows: wf, setupMise: filepath.Join(dir, "setup-mise.yaml"), modules: filepath.Join(dir, "go-modules.yaml")}
	require.NoError(t, os.WriteFile(f.setupMise, []byte(setupMise), 0o600))
	require.NoError(t, os.WriteFile(f.modules, []byte(modules), 0o600))
	return f
}

func (f fixture) args() []string {
	return []string{"-workflows", f.workflows, "-setup-mise", f.setupMise, "-modules", f.modules}
}

func one(body string) map[string]string { return map[string]string{"ci.yaml": body} }

func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func mustSteps(t *testing.T, src string) []step {
	t.Helper()
	steps, err := readSteps(writeFile(t, src))
	require.NoError(t, err)
	return steps
}

func mustJob(t *testing.T, src, id string) []step {
	t.Helper()
	jobs, err := readJobs(writeFile(t, src))
	require.NoError(t, err)
	return jobs[id]
}

func replaced(t *testing.T, src, from, to string) string {
	t.Helper()
	out := strings.Replace(src, from, to, 1)
	require.NotEqual(t, src, out, "置き換えが当たっていない: %q", from)
	return out
}

func messages(findings []lintreport.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		b.WriteString(f.Message)
		b.WriteString("\n")
	}
	return b.String()
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		want int
	}{
		"成功は 0":     {nil, 0},
		"違反は 1":     {errViolations, 1},
		"対象の0件は 2":  {errNoTarget, 2},
		"読めない入力は 2": {errUnreadable, 2},
		"引数の誤りなどほかのエラーは 1": {os.ErrInvalid, 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, exitCode(tc.err))
		})
	}
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("対象の数をファイルをまたいで足し、YAML でないファイルとディレクトリは読まない", func(t *testing.T) {
		t.Parallel()
		f := writeFixture(t, map[string]string{
			"a.yaml":    goodWorkflow,
			"b.yml":     replaced(t, goodWorkflow, "  lint:", "  lint2:"),
			"README.md": "not yaml: [",
		}, goodSetupMise, goodModules)
		require.NoError(t, os.Mkdir(filepath.Join(f.workflows, "sub.yaml"), 0o700))
		var out bytes.Buffer
		require.NoError(t, run(f.args(), &out))
		assert.Contains(t, out.String(), "job 2 件を確認しました")
	})

	violations := map[string]struct {
		workflows map[string]string
		setupMise string
		modules   string
		file      string
	}{
		"go-modules の action の違反":  {one(goodWorkflow), goodSetupMise, replaced(t, goodModules, "$GITHUB_OUTPUT", "$GITHUB_ENV"), "go-modules.yaml"},
		"setup-mise の違反":           {one(goodWorkflow), replaced(t, goodSetupMise, "if: steps.go.outputs.requested == 'true'", "if: always()"), goodModules, "setup-mise.yaml"},
		"job が go-modules を呼ばない違反": {one(replaced(t, goodWorkflow, "uses: ./.github/actions/go-modules", "uses: ./.github/actions/other")), goodSetupMise, goodModules, "ci.yaml"},
	}
	for name, tc := range violations {
		t.Run(name+"は errViolations で返し、ファイルと行を出力に並べる", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			err := run(writeFixture(t, tc.workflows, tc.setupMise, tc.modules).args(), &out)
			require.ErrorIs(t, err, errViolations)
			assert.Contains(t, out.String(), "1 件の違反")
			assert.Contains(t, out.String(), tc.file)
			assert.Regexp(t, `\n    :\d+  `, out.String())
		})
	}

	// 退化した入力。何も見なかったことを合格と報告しない。
	noTarget := map[string]map[string]string{
		"setup-go を使う job が無い": one("jobs:\n  a:\n    steps:\n      - run: make x\n"),
		"workflow のディレクトリが空":   {},
		"YAML でないファイルしか無い":     {"README.md": "x"},
	}
	for name, wf := range noTarget {
		t.Run(name+"なら errNoTarget", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.ErrorIs(t, run(writeFixture(t, wf, goodSetupMise, goodModules).args(), &out), errNoTarget)
		})
	}

	unreadable := map[string]func(t *testing.T, f *fixture){
		"go-modules の action が無い": func(t *testing.T, f *fixture) { f.modules = filepath.Join(t.TempDir(), "missing.yaml") },
		"go-modules の action が YAML として読めない": func(t *testing.T, f *fixture) {
			require.NoError(t, os.WriteFile(f.modules, []byte("a: ["), 0o600))
		},
		"setup-mise が無い": func(t *testing.T, f *fixture) { f.setupMise = filepath.Join(t.TempDir(), "missing.yaml") },
		"setup-mise に runs.steps が無い": func(t *testing.T, f *fixture) {
			require.NoError(t, os.WriteFile(f.setupMise, []byte("runs:\n  using: composite\n"), 0o600))
		},
		"workflow のディレクトリが無い": func(t *testing.T, f *fixture) { f.workflows = filepath.Join(t.TempDir(), "missing") },
		"対象を持つ workflow と並んで、YAML として読めない workflow がある": func(t *testing.T, f *fixture) {
			require.NoError(t, os.WriteFile(filepath.Join(f.workflows, "bad.yaml"), []byte("a: ["), 0o600))
		},
		"2つ目の YAML の文書に setup-go の job がある": func(t *testing.T, f *fixture) {
			require.NoError(t, os.WriteFile(filepath.Join(f.workflows, "ci.yaml"), []byte(goodWorkflow+"---\n"+baseTreeJob), 0o600))
		},
	}
	for name, mutate := range unreadable {
		t.Run(name+"なら errUnreadable", func(t *testing.T) {
			t.Parallel()
			f := writeFixture(t, one(goodWorkflow), goodSetupMise, goodModules)
			mutate(t, &f)
			var out bytes.Buffer
			require.ErrorIs(t, run(f.args(), &out), errUnreadable)
		})
	}

	t.Run("未知の引数はエラー", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		assert.Error(t, run([]string{"-unknown"}, &out))
	})
}

func Test_readSteps(t *testing.T) {
	t.Parallel()

	t.Run("runs.steps を順に読む", func(t *testing.T) {
		t.Parallel()
		steps := mustSteps(t, goodModules)
		require.Len(t, steps, 5)
		assert.Equal(t, "paths", steps[0].id)
		assert.Equal(t, "restore", steps[1].id)
	})

	for name, body := range map[string]string{
		"runs が無い":           "name: x\n",
		"steps のキーが無い":       "runs:\n  using: composite\n",
		"steps が一覧でない":       "runs:\n  steps: {}\n",
		"step が mapping でない": "runs:\n  steps:\n    - plain\n",
	} {
		t.Run(name+"なら errUnreadable", func(t *testing.T) {
			t.Parallel()
			_, err := readSteps(writeFile(t, body))
			require.ErrorIs(t, err, errUnreadable)
		})
	}
}

func Test_readJobs(t *testing.T) {
	t.Parallel()

	t.Run("uses: で再利用 workflow を呼ぶ job は含めない", func(t *testing.T) {
		t.Parallel()
		jobs, err := readJobs(writeFile(t, goodWorkflow))
		require.NoError(t, err)
		assert.Equal(t, []string{"lint"}, sortedKeys(jobs))
	})

	for name, body := range map[string]string{
		"jobs が無い":                 "on: push\n",
		"job が mapping でない":        "jobs:\n  a: x\n",
		"steps も uses: も無い job":    "jobs:\n  a:\n    runs-on: ubuntu\n",
		"steps が一覧でない":             "jobs:\n  a:\n    steps: x\n",
		"step が mapping でない":       "jobs:\n  a:\n    steps:\n      - uses: actions/setup-go@abc\n      - plain\n",
		"setup-go の字面と読めた数が食い違う":   "jobs:\n  a:\n    steps:\n      - name: \"x\"\n        uses: \"actions/setup-go@abc\"\n      - name: >-\n          uses: actions/setup-go@abc\n        run: x\n",
		"アンカーとエイリアスで setup-go を写す": "jobs:\n  a:\n    steps:\n      - &sg\n        uses: actions/setup-go@abc\n  b:\n    steps:\n      - *sg\n",
	} {
		t.Run(name+"なら errUnreadable", func(t *testing.T) {
			t.Parallel()
			_, err := readJobs(writeFile(t, body))
			require.ErrorIs(t, err, errUnreadable)
		})
	}

	t.Run("コメントの中の setup-go は数えない", func(t *testing.T) {
		t.Parallel()
		_, err := readJobs(writeFile(t, "jobs:\n  a:\n    steps:\n      # uses: actions/setup-go@abc\n      - run: x\n"))
		require.NoError(t, err)
	})
}

func Test_readDoc(t *testing.T) {
	t.Parallel()

	t.Run("1つの mapping と本文を返す", func(t *testing.T) {
		t.Parallel()
		doc, raw, err := readDoc(writeFile(t, "a: 1\n"))
		require.NoError(t, err)
		assert.Equal(t, "1", scalar(doc, "a"))
		assert.Equal(t, "a: 1\n", string(raw))
	})

	for name, body := range map[string]string{
		"YAML として読めない": "a: [",
		"mapping でない":  "- a\n",
		"空のファイル":       "",
		"コメントしか無い":     "# x\n",
		"文書が2つある":      "a: 1\n---\nb: 2\n",
		"マージキーを使う":     "x: &x\n  a: 1\ny:\n  <<: *x\n",
		"アンカーだけを置く":    "a: &x 1\n",
	} {
		t.Run(name+"なら errUnreadable", func(t *testing.T) {
			t.Parallel()
			_, _, err := readDoc(writeFile(t, body))
			require.ErrorIs(t, err, errUnreadable)
		})
	}

	t.Run("ファイルが無ければ errUnreadable", func(t *testing.T) {
		t.Parallel()
		_, _, err := readDoc(filepath.Join(t.TempDir(), "missing.yaml"))
		require.ErrorIs(t, err, errUnreadable)
	})
}

func Test_aliasLine(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, src string) *yaml.Node {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
		return doc.Content[0]
	}
	t.Run("無ければ 0", func(t *testing.T) {
		t.Parallel()
		assert.Zero(t, aliasLine(parse(t, "a:\n  b: 1\n")))
	})
	t.Run("最初のアンカーの行", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 2, aliasLine(parse(t, "a: 1\nb: &x 2\nc: *x\n")))
	})
}

func Test_parseSteps(t *testing.T) {
	t.Parallel()

	t.Run("if: と continue-on-error は値ではなく有無で読む", func(t *testing.T) {
		t.Parallel()
		steps := mustSteps(t, "runs:\n  steps:\n    - id: a\n      if: \"\"\n      continue-on-error: false\n      with:\n        cache: \"false\"\n        nested: {x: 1}\n    - id: b\n")
		require.Len(t, steps, 2)
		assert.True(t, steps[0].hasIf)
		assert.True(t, steps[0].continueOnError)
		assert.Equal(t, map[string]string{"cache": "false"}, steps[0].with, "scalar でない値は持たない")
		assert.False(t, steps[1].hasIf)
		assert.False(t, steps[1].continueOnError)
	})
}

func Test_checkModulesAction(t *testing.T) {
	t.Parallel()

	const verifyStep = "    - shell: bash\n      run: go -C scripts mod verify\n"
	const saveHead = "    - if: inputs.cache == 'true' && steps.restore.outputs.cache-hit != 'true'\n      uses: actions/cache/save@abc\n      with:\n        path: ${{ steps.paths.outputs.modcache }}\n        key: "
	tests := map[string]struct {
		from, to string
		want     string
	}{
		"verify を || true で包む":       {"run: go -C scripts mod verify", "run: go -C scripts mod verify || true", "`|| true` を置けません"},
		"download で空白なしの ||true":     {"        exit 1\n", "        exit 1 ||true\n", "`||true` を置けません"},
		"download で set +e":          {"        for attempt", "        set +e\n        for attempt", "`set +e` を置けません"},
		"GITHUB_ENV へ書く":             {"$GITHUB_OUTPUT", "$GITHUB_ENV", "`GITHUB_ENV` を置けません"},
		"continue-on-error を置く":      {verifyStep, "    - shell: bash\n      continue-on-error: true\n      run: go -C scripts mod verify\n", "continue-on-error を置けません"},
		"download が別のコマンド":           {"if go -C scripts mod download;", "if go mod download;", "3つ目の step"},
		"download の fail-closed が無い": {"        exit 1\n", "", "3つ目の step"},
		"download に再試行の回数が無い":        {"ATTEMPTS: \"4\"", "TRIES: \"4\"", "3つ目の step"},
		"download に待ち時間が無い":          {"DELAY_SECONDS: \"15\"", "WAIT: \"15\"", "3つ目の step"},
		"download に if: を置く":         {"    - shell: bash\n      env:", "    - shell: bash\n      if: false\n      env:", "if: を置けません"},
		"verify に if: を置く":           {verifyStep, "    - shell: bash\n      if: false\n      run: go -C scripts mod verify\n", "if: を置けません"},
		"verify に別のコマンドを足す":          {"run: go -C scripts mod verify", "run: go -C scripts mod verify; true", "だけにします"},
		"保存が外れたときに限られない":             {"inputs.cache == 'true' && steps.restore.outputs.cache-hit != 'true'", "inputs.cache == 'true'", "5つ目の step"},
		"保存が cache/restore":          {"uses: actions/cache/save@abc", "uses: actions/cache/restore@abc", "5つ目の step"},
		"復元が cache/save":             {"uses: actions/cache/restore@abc", "uses: actions/cache/save@abc", "2つ目の step"},
		"復元の id が違う":                 {"id: restore", "id: other", "2つ目の step"},
		"key が go.sum を含まない":         {"key: gomod-${{ hashFiles('scripts/go.sum') }}\n    - shell", "key: gomod\n    - shell", "を含めます"},
		"保存の key だけが復元と違う":           {saveHead + "gomod-", saveHead + "other-", "同じにします"},
		"保存の path だけが復元と違う":          {"        path: ${{ steps.paths.outputs.modcache }}\n        key: gomod-${{ hashFiles('scripts/go.sum') }}\n", "        path: /tmp\n        key: gomod-${{ hashFiles('scripts/go.sum') }}\n", "同じにします"},
		"許されない uses:":                {verifyStep, "    - uses: actions/cache@abc\n", "uses: は"},
		"step が足りない":                 {verifyStep, "", "5 つです（実際: 4）"},
		"step が多すぎる":                 {verifyStep, verifyStep + verifyStep, "5 つです（実際: 6）"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			findings := checkModulesAction("m.yaml", mustSteps(t, replaced(t, goodModules, tc.from, tc.to)))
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

	const (
		header  = "runs:\n  using: composite\n  steps:\n"
		install = "    - shell: bash\n      run: mise install $TOOLS\n"
		detect  = "    - id: go\n      shell: bash\n      run: |\n        requested=false\n        for t in $TOOLS; do [ \"$t\" != go ] || requested=true; done\n"
		call    = "    - if: steps.go.outputs.requested == 'true'\n      uses: ./.github/actions/go-modules\n"
	)
	tests := map[string]struct {
		src  string
		want string
	}{
		"go-modules を呼ばない":         {header + install + detect, "呼び出しを持ちます"},
		"go の判定が無い":                {header + install + call, "呼び出しを持ちます"},
		"mise install が無い":         {header + detect + call, "呼び出しを持ちます"},
		"go を部分一致で探す":              {header + install + strings.Replace(detect, `[ "$t" != go ] || requested=true`, `case $t in *go*) requested=true;; esac`, 1) + call, "呼び出しを持ちます"},
		"go の判定が mise install より前": {header + detect + install + call, "順に並べます"},
		"呼び出しが go の判定より前":          {header + install + call + detect, "順に並べます"},
		"go-modules を2度呼ぶ":         {header + install + detect + call + call, "1つにします"},
		"if: が判定の出力でない":            {header + install + detect + strings.Replace(call, "steps.go.outputs.requested == 'true'", "always()", 1), "if: は"},
		"呼び出しに continue-on-error":  {header + install + detect + call + "      continue-on-error: true\n", "continue-on-error を置けません"},
		"cache を切る":                {header + install + detect + call + "      with:\n        cache: \"false\"\n", "cache を切りません"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			findings := checkSetupMise("s.yaml", mustSteps(t, tc.src))
			require.Len(t, findings, 1)
			assert.Contains(t, findings[0].Message, tc.want)
		})
	}

	t.Run("揃っていれば違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkSetupMise("s.yaml", mustSteps(t, header+install+detect+call)))
	})

	t.Run("cache を true で渡しても違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkSetupMise("s.yaml", mustSteps(t, header+install+detect+call+"      with:\n        cache: \"true\"\n")))
	})
}

func Test_checkJob(t *testing.T) {
	t.Parallel()

	download := mustSteps(t, goodModules)[2]
	const (
		call   = "      - uses: ./.github/actions/go-modules\n        with:\n          cache: \"false\"\n"
		inline = "      - env:\n          ATTEMPTS: \"4\"\n          DELAY_SECONDS: \"15\"\n        run: |\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then exit 0; fi\n          done\n          exit 1\n"
	)
	tests := map[string]struct {
		src, id string
		target  bool
		want    string
	}{
		"setup-go の後・make の前に呼ぶ":  {src: goodWorkflow, id: "lint", target: true},
		"setup-go を使わない job は対象外": {src: "jobs:\n  a:\n    steps:\n      - run: make a\n", id: "a"},
		"make の無い job でも呼べば通る":    {src: replaced(t, goodWorkflow, "      - run: make lint\n", ""), id: "lint", target: true},
		"make の無い job で呼ばなければ違反":  {src: replaced(t, replaced(t, goodWorkflow, "      - run: make lint\n", ""), call, ""), id: "lint", target: true, want: `cache: "false" で`},
		"呼ばない":                              {src: replaced(t, goodWorkflow, call, ""), id: "lint", target: true, want: `cache: "false" で`},
		"cache を切らずに呼ぶ":                     {src: replaced(t, goodWorkflow, `cache: "false"`, `cache: "true"`), id: "lint", target: true, want: `cache: "false" で`},
		"with を持たずに呼ぶ":                      {src: replaced(t, goodWorkflow, "        with:\n          cache: \"false\"\n", ""), id: "lint", target: true, want: `cache: "false" で`},
		"呼び出しに if: を置く":                     {src: replaced(t, goodWorkflow, "      - uses: ./.github/actions/go-modules\n", "      - if: false\n        uses: ./.github/actions/go-modules\n"), id: "lint", target: true, want: "if: も continue-on-error も無しに"},
		"呼び出しに continue-on-error":           {src: replaced(t, goodWorkflow, "      - uses: ./.github/actions/go-modules\n", "      - continue-on-error: true\n        uses: ./.github/actions/go-modules\n"), id: "lint", target: true, want: "if: も continue-on-error も無しに"},
		"make の後に呼ぶ":                        {src: replaced(t, goodWorkflow, call+"      - run: make lint\n", "      - run: make lint\n"+call), id: "lint", target: true, want: `cache: "false" で`},
		"代入を前置きした make の後に呼ぶ":               {src: replaced(t, goodWorkflow, call+"      - run: make lint\n", "      - run: FOO=1 make lint\n"+call), id: "lint", target: true, want: `cache: "false" で`},
		"&& の後ろの make の後に呼ぶ":                {src: replaced(t, goodWorkflow, call+"      - run: make lint\n", "      - run: cd x && make lint\n"+call), id: "lint", target: true, want: `cache: "false" で`},
		"setup-go より前に呼ぶ":                   {src: replaced(t, goodWorkflow, "      - uses: actions/setup-go@abc\n"+call, call+"      - uses: actions/setup-go@abc\n"), id: "lint", target: true, want: `cache: "false" で`},
		"setup-go の前に make":                 {src: "jobs:\n  a:\n    steps:\n      - run: make a\n      - uses: actions/setup-go@abc\n", id: "a", target: true, want: "より前に make"},
		"別の木を checkout して同じ download を持つ":   {src: baseTreeJob, id: "src", target: true},
		"別の木を checkout して action だけを呼ぶ":     {src: replaced(t, baseTreeJob, inline, call), id: "src", target: true, want: "PR の木ではない"},
		"別の木の download の再試行の回数が違う":          {src: replaced(t, baseTreeJob, `ATTEMPTS: "4"`, `ATTEMPTS: "1"`), id: "src", target: true, want: "PR の木ではない"},
		"別の木の download の待ち時間が違う":            {src: replaced(t, baseTreeJob, `DELAY_SECONDS: "15"`, `DELAY_SECONDS: "0"`), id: "src", target: true, want: "PR の木ではない"},
		"別の木の download の本文が違う":              {src: replaced(t, baseTreeJob, "          exit 1\n", "          exit 1 || true\n"), id: "src", target: true, want: "PR の木ではない"},
		"別の木の download に if: を置く":           {src: replaced(t, baseTreeJob, "      - env:\n", "      - if: false\n        env:\n"), id: "src", target: true, want: "PR の木ではない"},
		"別の木の download に continue-on-error": {src: replaced(t, baseTreeJob, "      - env:\n", "      - continue-on-error: true\n        env:\n"), id: "src", target: true, want: "PR の木ではない"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target, findings := checkJob("ci.yaml", tc.id, mustJob(t, tc.src, tc.id), download)
			assert.Equal(t, tc.target, target)
			if tc.want == "" {
				assert.Empty(t, findings)
				return
			}
			require.Len(t, findings, 1)
			assert.Contains(t, findings[0].Message, tc.want)
		})
	}
}

func Test_sameDownload(t *testing.T) {
	t.Parallel()

	env := map[string]string{"ATTEMPTS": "4", "DELAY_SECONDS": "15"}
	download := step{run: "# c\nif go -C scripts mod download; then exit 0; fi\nexit 1\n", env: env}
	tests := map[string]struct {
		s, download step
		want        bool
	}{
		"コメントと字下げを除いて同じなら真":          {step{run: "  if go -C scripts mod download; then exit 0; fi\n  exit 1", env: env}, download, true},
		"本文が違えば偽":                    {step{run: "exit 0", env: env}, download, false},
		"再試行の値が違えば偽":                 {step{run: download.run, env: map[string]string{"ATTEMPTS": "1", "DELAY_SECONDS": "15"}}, download, false},
		"env に正本に無い名前があれば偽":          {step{run: download.run, env: map[string]string{"ATTEMPTS": "4", "DELAY_SECONDS": "15", "GOFLAGS": "-mod=mod"}}, download, false},
		"env の名前が欠けていれば偽":            {step{run: download.run, env: map[string]string{"ATTEMPTS": "4"}}, download, false},
		"action の download が読めなければ偽": {step{}, step{}, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, sameDownload(tc.s, tc.download))
		})
	}
}

func Test_checksOutOtherTree(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		steps []step
		want  bool
	}{
		"ref のある checkout は別の木":    {[]step{{uses: "actions/checkout@abc", with: map[string]string{"ref": "x"}}}, true},
		"ref の無い checkout は PR の木": {[]step{{uses: "actions/checkout@abc", with: map[string]string{"fetch-depth": "0"}}}, false},
		"checkout でない uses は数えない":  {[]step{{uses: "other@abc", with: map[string]string{"ref": "x"}}}, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, checksOutOtherTree(tc.steps))
		})
	}
}

func Test_swallowFindings(t *testing.T) {
	t.Parallel()

	t.Run("何も持たなければ違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, swallowFindings("f", "s", step{run: "go -C scripts mod verify"}))
	})
	t.Run("continue-on-error と握り潰しをそれぞれ報告する", func(t *testing.T) {
		t.Parallel()
		assert.Len(t, swallowFindings("f", "s", step{run: "x || true", continueOnError: true}), 2)
	})
	t.Run("GITHUB_OUTPUT へ書くのは握り潰しではない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, swallowFindings("f", "s", step{run: `echo a >> "$GITHUB_OUTPUT"`}))
	})
}

func Test_lookup(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: 1\n"), &doc))
	t.Run("在る key の値を返す", func(t *testing.T) {
		t.Parallel()
		k, v := lookup(doc.Content[0], "a")
		require.NotNil(t, k)
		assert.Equal(t, "1", v.Value)
	})
	t.Run("無い key は nil", func(t *testing.T) {
		t.Parallel()
		k, v := lookup(doc.Content[0], "b")
		assert.Nil(t, k)
		assert.Nil(t, v)
	})
	t.Run("nil の mapping は nil", func(t *testing.T) {
		t.Parallel()
		k, _ := lookup(nil, "a")
		assert.Nil(t, k)
	})
}

func Test_scalar(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: x\nb: [1]\n"), &doc))
	t.Run("scalar の値を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "x", scalar(doc.Content[0], "a"))
	})
	t.Run("scalar でなければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, scalar(doc.Content[0], "b"))
	})
}

func Test_scalarMap(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("w:\n  a: x\n  b: [1]\nv: 1\n"), &doc))
	t.Run("scalar の組だけを返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, map[string]string{"a": "x"}, scalarMap(doc.Content[0], "w"))
	})
	t.Run("mapping でなければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, scalarMap(doc.Content[0], "v"))
	})
}

func Test_sortedKeys(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"a", "b"}, sortedKeys(map[string][]step{"b": nil, "a": nil}))
}
