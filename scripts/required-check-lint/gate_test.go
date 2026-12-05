package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/checksdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gomodules"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/harden"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/requiredchecks"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/sandboxfixture"
)

func parsed(t *testing.T, file, src string) wfDoc {
	t.Helper()
	d, f := parseWorkflow(Source{File: file, Source: src})
	require.Nil(t, f)
	return d
}

func yamlNode(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return doc.Content[0]
}

func messages(findings []lintreport.Finding) string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Message)
	}
	return strings.Join(out, "\n")
}

func boolPtr(v bool) *bool { return &v }

func declCheck(name, workflow, scope string, req bool) checksdecl.Check {
	return checksdecl.Check{Name: name, Workflow: workflow, Paths: []string{}, Scope: scope, Required: boolPtr(req)}
}

// editorconfig-checker-disable -- raw string の fixture は埋め込んだ YAML / シェルの字下げを持つ。撤回: fixture を外部ファイルへ移したとき

const prGateSrc = `on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
jobs:
  changes:
    runs-on: x
    steps:
      - uses: actions/checkout@x
      - id: changes
        run: make ci-changes RUNNER_MODE=host
  call-a:
    needs: changes
    if: ${{ !cancelled() && (needs.changes.result != 'success' || contains(fromJSON(needs.changes.outputs.run), 'a')) }}
    uses: ./.github/workflows/a.yaml
  call-b:
    needs: changes
    if: ${{ !cancelled() && (needs.changes.result != 'success' || contains(fromJSON(needs.changes.outputs.run), 'b')) }}
    uses: ./.github/workflows/b.yaml
  gate:
    needs: [changes, call-a, call-b]
    if: always()
    runs-on: x
    steps:
      - uses: actions/checkout@x
      - env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-gate RUNNER_MODE=host
`

const lineVerifySrc = `on:
  push:
jobs:
  call-a:
    uses: ./.github/workflows/a.yaml
  line-gate:
    needs: call-a
    if: always()
    runs-on: x
    steps:
      - env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-line-gate RUNNER_MODE=host
`

// editorconfig-checker-enable

// jobOf は、fixture の src から job id の区間（次の job の手前まで）を返す。
func jobOf(src, id string) string {
	start := strings.Index(src, "\n  "+id+":\n")
	if start < 0 {
		return ""
	}
	rest := src[start+1:]
	next := len(rest)
	for i := 1; i < len(rest); i++ {
		if rest[i-1] == '\n' && strings.HasPrefix(rest[i:], "  ") && !strings.HasPrefix(rest[i:], "   ") {
			next = i
			break
		}
	}
	return rest[:next]
}

func withoutJob(src, id string) string { return strings.Replace(src, jobOf(src, id), "", 1) }

func gateSpecAB() gateSpec {
	return gateSpec{
		file: prGateFile, job: gateJob, step: gateStep, fixed: []string{changesJob}, gated: true, types: baseTypes,
		checks: []checksdecl.Check{declCheck("a", "a.yaml", checksdecl.ScopeTree, true), declCheck("b", "b.yaml", checksdecl.ScopeChange, true)},
	}
}

func Test_gateFindings(t *testing.T) {
	t.Parallel()

	decl := checksdecl.Decl{Checks: []checksdecl.Check{declCheck("a", "a.yaml", checksdecl.ScopeTree, true), declCheck("b", "b.yaml", checksdecl.ScopeChange, true)}}
	valid := func() []Source {
		return []Source{
			{File: "wf/pr-gate.yaml", Source: prGateSrc},
			{File: "wf/line-verify.yaml", Source: lineVerifySrc},
			{File: "wf/a.yaml", Source: "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n"},
			{File: "wf/b.yaml", Source: "on:\n  workflow_call:\njobs:\n  b:\n    runs-on: x\n"},
		}
	}
	in := gateInput{
		contexts: []requiredchecks.Context{{Name: "gate", File: "r/lines.json"}, {Name: "line-gate", File: "r/deploy-admin.json"}},
		decl:     decl, checksPath: "checks.json", workflowsDir: "wf", rulesetsDir: "r",
	}

	t.Run("宣言と workflow が一致すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, gateFindings(in, valid()))
	})

	t.Run("解釈できない workflow は違反1件にし、gate の workflow が無いとは報告しない", func(t *testing.T) {
		t.Parallel()
		srcs := valid()
		srcs[0].Source = "on: [\n"
		got := gateFindings(in, srcs)
		msgs := messages(got)
		assert.Contains(t, msgs, "workflow を解釈できません")
		assert.NotContains(t, msgs, "pr-gate.yaml がありません")
		// 読めない pr-gate.yaml の job は数えられないので、gate の報告 job が0件として現れる。
		assert.Contains(t, msgs, "required context `gate` を報告する job は 1 件必要です（実際: 0）")
	})

	t.Run("gate と線の検証の workflow が無ければそれぞれ報告する", func(t *testing.T) {
		t.Parallel()
		got := gateFindings(in, valid()[2:])
		msgs := messages(got)
		assert.Contains(t, msgs, "pr-gate.yaml がありません")
		assert.Contains(t, msgs, "line-verify.yaml がありません")
		files := map[string]bool{}
		for _, f := range got {
			files[f.File] = true
		}
		assert.True(t, files[filepath.Join("wf", prGateFile)])
		assert.True(t, files[filepath.Join("wf", lineVerifyFile)])
	})

	t.Run("線の ruleset が gate のほかの context を required とすれば違反", func(t *testing.T) {
		t.Parallel()
		extra := in
		extra.contexts = append([]requiredchecks.Context{{Name: "build", File: "r/lines.json"}}, in.contexts...)
		srcs := append(valid(), Source{File: "wf/ci.yaml", Source: "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n"})
		got := gateFindings(extra, srcs)
		require.Len(t, got, 1)
		assert.Equal(t, filepath.Join("r", linesRulesetFile), got[0].File)
		assert.Contains(t, got[0].Message, "（実際: [build, gate]）")
	})

	t.Run("線の検証の workflow が push のほかのイベントでも起動すれば違反", func(t *testing.T) {
		t.Parallel()
		srcs := valid()
		srcs[1].Source = strings.Replace(lineVerifySrc, "on:\n  push:\n", "on:\n  push:\n  pull_request:\n", 1)
		got := gateFindings(in, srcs)
		require.Len(t, got, 1, messages(got))
		assert.Equal(t, "wf/line-verify.yaml", got[0].File)
		assert.Contains(t, got[0].Message, "push のほかのイベント（pull_request）")
	})

	t.Run("gate の workflow の pull_request の types が edited を欠けば違反", func(t *testing.T) {
		t.Parallel()
		srcs := valid()
		srcs[0].Source = strings.Replace(prGateSrc, ", edited]", "]", 1)
		got := gateFindings(in, srcs)
		require.Len(t, got, 1, messages(got))
		assert.Equal(t, "wf/pr-gate.yaml", got[0].File)
		assert.Contains(t, got[0].Message, "（無いもの: edited）")
	})

	t.Run("呼ばれる workflow が pull_request で起動すれば違反", func(t *testing.T) {
		t.Parallel()
		srcs := valid()
		srcs[2].Source = "on:\n  pull_request:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n"
		got := gateFindings(in, srcs)
		require.Len(t, got, 1, messages(got))
		assert.Equal(t, "wf/a.yaml", got[0].File)
		assert.Contains(t, got[0].Message, "pull_request で起動します")
	})

	t.Run("呼ばれる workflow がすべて解釈できなければ、それぞれを違反にする", func(t *testing.T) {
		t.Parallel()
		srcs := valid()
		srcs[2].Source = "on: [\n"
		srcs[3].Source = "on: [\n"
		got := gateFindings(in, srcs)
		require.Len(t, got, 2, messages(got))
		assert.Equal(t, "wf/a.yaml", got[0].File)
		assert.Equal(t, "wf/b.yaml", got[1].File)
		assert.Contains(t, messages(got), "workflow を解釈できません")
	})
}

func Test_parseWorkflow(t *testing.T) {
	t.Parallel()

	t.Run("イベントと job を宣言の順に読む", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "a.yaml", "on:\n  push:\n  pull_request:\njobs:\n  x:\n    runs-on: a\n  y:\n    runs-on: b\n")
		require.Len(t, d.events, 2)
		assert.Equal(t, "push", d.events[0].name)
		assert.Equal(t, 2, d.events[0].line)
		require.Len(t, d.jobs, 2)
		assert.Equal(t, "y", d.jobs[1].id)
		assert.Equal(t, 7, d.jobs[1].line)
	})

	for name, c := range map[string]struct {
		src  string
		line int
		want string
	}{
		"YAML でない":            {"on: [\n", 1, "workflow を解釈できません"},
		"空の文書":                {"", 1, "最上位が mapping ではありません"},
		"最上位が配列":              {"- a\n", 1, "最上位が mapping ではありません"},
		"on: が無い":             {"jobs:\n  a:\n    runs-on: x\n", 1, "on: がありません"},
		"on: の値が読めない":         {"on:\n  - [a]\njobs:\n  a:\n    runs-on: x\n", 1, "イベント名ではありません"},
		"jobs: が無い":           {"on: push\n", 1, "jobs: がありません"},
		"jobs: が mapping でない": {"on: push\njobs: []\n", 2, "jobs: が mapping ではありません"},
		"job の値が mapping でない": {"on: push\njobs:\n  a: x\n", 3, "「id: mapping」の形ではありません"},
		"job のマージキーが name と secrets を足す": {
			"x-job: &j\n  name: Gate\n  secrets: inherit\non: push\njobs:\n  a:\n    <<: *j\n    runs-on: x\n", 7, "マージキー（<<）は使えません",
		},
		"job の値が別名": {"x-job: &j\n  runs-on: x\non: push\njobs:\n  a: *j\n", 5, "別名（*）は使えません"},
		"最上位のマージキーが concurrency を足す": {"x: &x\n  concurrency: g\non: push\n<<: *x\njobs:\n  a:\n    runs-on: x\n", 4, "マージキー（<<）は使えません"},
		"最上位のマージキーが on を足す":          {"x: &x\n  on: push\n<<: *x\njobs:\n  a:\n    runs-on: x\n", 3, "マージキー（<<）は使えません"},
		"pull_request の値が別名":         {"x-pr: &pr\n  paths: [x]\non:\n  pull_request: *pr\njobs:\n  a:\n    runs-on: x\n", 4, "別名（*）は使えません"},
		"pull_request のマージキー":        {"x-pr: &pr\n  paths: [x]\non:\n  pull_request:\n    <<: *pr\njobs:\n  a:\n    runs-on: x\n", 5, "マージキー（<<）は使えません"},
		"step の値が別名":                 {"x: &x echo\non: push\njobs:\n  a:\n    steps:\n      - run: *x\n", 6, "別名（*）は使えません"},
		"スカラーでないキー":                  {"on: push\njobs:\n  a:\n    ? [b]\n    : x\n", 4, "スカラーでないキーは使えません"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, f := parseWorkflow(Source{File: "a.yaml", Source: c.src})
			require.NotNil(t, f)
			assert.Equal(t, "a.yaml", f.File)
			assert.Equal(t, c.line, f.Line)
			assert.Contains(t, f.Message, c.want)
		})
	}
}

func Test_lookup(t *testing.T) {
	t.Parallel()

	m := yamlNode(t, "a: 1\nb:\n  c: 2\n")

	t.Run("key と値の node を返す", func(t *testing.T) {
		t.Parallel()
		k, v := lookup(m, "b")
		require.NotNil(t, k)
		assert.Equal(t, 2, k.Line)
		assert.Equal(t, yaml.MappingNode, v.Kind)
	})

	t.Run("無い key は両方 nil", func(t *testing.T) {
		t.Parallel()
		k, v := lookup(m, "c")
		assert.Nil(t, k)
		assert.Nil(t, v)
	})

	t.Run("mapping でなければ両方 nil", func(t *testing.T) {
		t.Parallel()
		k, v := lookup(yamlNode(t, "- a\n"), "a")
		assert.Nil(t, k)
		assert.Nil(t, v)
		k, v = lookup(nil, "a")
		assert.Nil(t, k)
		assert.Nil(t, v)
	})
}

func Test_readEvents(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"単一値":   {"pull_request", []string{"pull_request"}},
		"配列":    {"[push, workflow_call]", []string{"push", "workflow_call"}},
		"マッピング": {"push:\n  branches: [a]\nworkflow_call:\n", []string{"push", "workflow_call"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := readEvents(yamlNode(t, c.src))
			require.NoError(t, err)
			names := make([]string, 0, len(got))
			for _, e := range got {
				names = append(names, e.name)
			}
			assert.Equal(t, c.want, names)
		})
	}

	t.Run("マッピング記法だけがイベントの値を持つ", func(t *testing.T) {
		t.Parallel()
		got, err := readEvents(yamlNode(t, "push:\n  branches: [a]\n"))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, yaml.MappingNode, got[0].value.Kind)
		got, err = readEvents(yamlNode(t, "[push]"))
		require.NoError(t, err)
		assert.Nil(t, got[0].value)
	})

	for name, src := range map[string]string{
		"配列の要素がスカラーでない":    "[[push]]",
		"マッピングのキーがスカラーでない": "? [push]\n: x\n",
	} {
		t.Run(name+"ならエラー", func(t *testing.T) {
			t.Parallel()
			_, err := readEvents(yamlNode(t, src))
			require.ErrorIs(t, err, errEvents)
		})
	}

	t.Run("単一値・配列・マッピングのどれでもなければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := readEvents(&yaml.Node{Kind: yaml.AliasNode})
		require.ErrorIs(t, err, errEvents)
	})
}

func Test_opaqueNode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		line int
		what string
	}{
		"マージキーも別名も無ければ0":         {"a: &x [b]\nc:\n  - d: e\n", 0, ""},
		"深い mapping のマージキーの行を返す": {"a:\n  b:\n    - c: 1\n      <<: {d: 2}\n", 4, "マージキー（<<）"},
		"配列の要素の別名の行を返す":          {"a: &x 1\nb:\n  - *x\n", 3, "別名（*）"},
		"スカラーでないキーの行を返す":         {"? [a]\n: x\n", 1, "スカラーでないキー"},
		"文書の順で最初のものを返す":          {"a: &x 1\nb: *x\n<<: {c: 1}\n", 2, "別名（*）"},
		"引用符付きの << はマージキーではない":   {"'<<': x\n", 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			line, what := opaqueNode(yamlNode(t, c.src))
			assert.Equal(t, c.line, line)
			assert.Equal(t, c.what, what)
		})
	}
}

func Test_emptyEvent(t *testing.T) {
	t.Parallel()

	t.Run("配列や単一値の記法で値の node が無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.True(t, emptyEvent(nil))
	})

	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"空の値は空":      {"e:\n", true},
		"~ は空":       {"e: ~\n", true},
		"null は空":    {"e: null\n", true},
		"マッピングは空でない": {"e: {}\n", false},
		"空でないスカラーは空でない":    {"e: x\n", false},
		"別名は中身を読めないので空でない": {"a: &x {}\ne: *x\n", false},
		"配列は空でない":          {"e: []\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, v := lookup(yamlNode(t, c.src), "e")
			require.NotNil(t, v)
			assert.Equal(t, c.want, emptyEvent(v))
		})
	}
}

func Test_wfDoc_event(t *testing.T) {
	t.Parallel()

	d := parsed(t, "a.yaml", "on:\n  push:\n  pull_request:\njobs:\n  a:\n    runs-on: x\n")

	t.Run("在るイベントはその行とともに返す", func(t *testing.T) {
		t.Parallel()
		e, ok := d.event("pull_request")
		require.True(t, ok)
		assert.Equal(t, 3, e.line)
	})

	t.Run("無いイベントは偽を返す", func(t *testing.T) {
		t.Parallel()
		_, ok := d.event("workflow_call")
		assert.False(t, ok)
	})
}

func Test_wfJob_get(t *testing.T) {
	t.Parallel()

	t.Run("job の直下の key と値の node を返す", func(t *testing.T) {
		t.Parallel()
		j := parsed(t, "a.yaml", "on: push\njobs:\n  a:\n    if: always()\n    steps:\n      - if: x\n").jobs[0]
		k, v := j.get("if")
		require.NotNil(t, k)
		assert.Equal(t, 4, k.Line)
		assert.Equal(t, "always()", v.Value)
	})

	t.Run("step の key は job の直下の key として返さない", func(t *testing.T) {
		t.Parallel()
		k, _ := parsed(t, "a.yaml", "on: push\njobs:\n  a:\n    steps:\n      - if: x\n").jobs[0].get("if")
		assert.Nil(t, k)
	})
}

func Test_treeChecks(t *testing.T) {
	t.Parallel()

	d := checksdecl.Decl{Checks: []checksdecl.Check{
		declCheck("t1", "t1.yaml", checksdecl.ScopeTree, true),
		declCheck("c", "c.yaml", checksdecl.ScopeChange, true),
		declCheck("opt", "opt.yaml", checksdecl.ScopeTree, false),
		declCheck("t2", "t2.yaml", checksdecl.ScopeTree, true),
	}}
	plan := declCheck("plan", "plan.yaml", checksdecl.ScopeTree, true)
	plan.PlanEnv = "admin"
	d.Checks = append(d.Checks, plan)

	t.Run("scope が tree で required の検査を宣言の順に返し、plan_env を持つものは外す", func(t *testing.T) {
		t.Parallel()
		got := treeChecks(d)
		require.Len(t, got, 2)
		assert.Equal(t, "t1", got[0].Name)
		assert.Equal(t, "t2", got[1].Name)
	})

	t.Run("検査の無い宣言からは何も返さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, treeChecks(checksdecl.Decl{}))
	})
}

func Test_directFindings(t *testing.T) {
	t.Parallel()

	ok := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n")

	t.Run("報告する job がちょうど1つなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, directFindings([]requiredchecks.Context{{Name: "build", File: "r.json"}}, []wfDoc{ok}))
	})

	t.Run("複数の ruleset が名指す context は1度だけ数える", func(t *testing.T) {
		t.Parallel()
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "a.json"}, {Name: "build", File: "b.json"}}, []wfDoc{ok})
		assert.Empty(t, got)
	})

	for name, c := range map[string]struct {
		docs []wfDoc
		want string
	}{
		"報告する job が無い":       {nil, "（実際: 0）"},
		"2つの workflow が報告する": {[]wfDoc{ok, parsed(t, "wf/other.yaml", "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n")}, "（実際: 2）"},
	} {
		t.Run(name+"なら、最初に名指した ruleset へ報告する", func(t *testing.T) {
			t.Parallel()
			got := directFindings([]requiredchecks.Context{{Name: "build", File: "a.json"}, {Name: "build", File: "b.json"}}, c.docs)
			require.Len(t, got, 1)
			assert.Equal(t, "a.json", got[0].File)
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	gated := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\n    branches: # branch-set: ruleset\n      - 'a'\njobs:\n  build:\n    runs-on: x\n")

	t.Run("線の ruleset の context は印 gate を求める", func(t *testing.T) {
		t.Parallel()
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "r/lines.json"}}, []wfDoc{gated})
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "`# branch-set: gate` にします")
	})

	t.Run("デプロイブランチの ruleset の context は印 deploy-env を求める", func(t *testing.T) {
		t.Parallel()
		typed := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\n    types: [opened, synchronize, reopened, edited]\n    branches: # branch-set: gate\n      - 'a'\njobs:\n  build:\n    runs-on: x\n")
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}, {Name: "build", File: "r/deploy-security.json"}}, []wfDoc{typed})
		require.Len(t, got, 1, messages(got))
		assert.Contains(t, got[0].Message, "`# branch-set: deploy-env` にします（実際: gate）")
	})

	t.Run("デプロイブランチの ruleset だけが名指す context の workflow は、branches を持たなくても違反0件", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\n    types: [opened, synchronize, reopened, edited]\njobs:\n  build:\n    runs-on: x\n")
		assert.Empty(t, directFindings([]requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}}, []wfDoc{d}))
	})

	deployOn := func(types string) string {
		return "on:\n  pull_request:\n" + types + "    branches: # branch-set: deploy-env\n      - 'admin'\njobs:\n  build:\n    runs-on: x\n  plan:\n    runs-on: x\n"
	}
	deployContexts := []requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}, {Name: "plan", File: "r/deploy-admin.json"}}

	t.Run("デプロイブランチの ruleset の context の workflow の types が4つを含めば違反0件", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/deploy.yaml", deployOn("    types: [opened, synchronize, reopened, edited]\n"))
		assert.Empty(t, directFindings(deployContexts, []wfDoc{d}))
	})

	for name, c := range map[string]struct {
		types string
		line  int
		want  string
	}{
		"types が無い":  {"", 2, "（無いもの: opened, synchronize, reopened, edited）"},
		"edited が無い": {"    types: [opened, synchronize, reopened]\n", 3, "（無いもの: edited）"},
		"types が単一値": {"    types: edited\n", 3, "（無いもの: opened, synchronize, reopened）"},
	} {
		t.Run("デプロイブランチの ruleset の context の workflow の"+name+"なら、workflow ごとに1件の違反", func(t *testing.T) {
			t.Parallel()
			got := directFindings(deployContexts, []wfDoc{parsed(t, "wf/deploy.yaml", deployOn(c.types))})
			require.Len(t, got, 1, messages(got))
			assert.Equal(t, "wf/deploy.yaml", got[0].File)
			assert.Equal(t, c.line, got[0].Line)
			assert.Contains(t, got[0].Message, "deploy.yaml の pull_request の types は opened, synchronize, reopened, edited を含めます")
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	t.Run("pull_request の無い workflow には types の違反を重ねない", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/ci.yaml", "on:\n  push:\njobs:\n  build:\n    runs-on: x\n")
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}}, []wfDoc{d})
		require.Len(t, got, 1, messages(got))
		assert.Contains(t, got[0].Message, "pull_request トリガーがありません")
	})

	t.Run("線の ruleset の context の workflow には types を課さない", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\n    branches: # branch-set: gate\n      - 'a'\njobs:\n  build:\n    runs-on: x\n")
		assert.Empty(t, directFindings([]requiredchecks.Context{{Name: "build", File: "r/lines.json"}}, []wfDoc{d}))
	})

	for name, on := range map[string]string{
		"配列記法":  "on: [pull_request]\n",
		"単一値記法": "on: pull_request\n",
	} {
		t.Run("デプロイブランチの ruleset の context の workflow が"+name+"の pull_request なら、types の違反", func(t *testing.T) {
			t.Parallel()
			d := parsed(t, "wf/deploy.yaml", on+"jobs:\n  build:\n    runs-on: x\n")
			got := directFindings([]requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}}, []wfDoc{d})
			require.Len(t, got, 1, messages(got))
			assert.Contains(t, got[0].Message, "（無いもの: opened, synchronize, reopened, edited）")
		})
	}

	t.Run("デプロイブランチの ruleset の context を別々の workflow が報告すれば、types の違反は workflow ごとに1件", func(t *testing.T) {
		t.Parallel()
		a := parsed(t, "wf/a.yaml", "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n")
		b := parsed(t, "wf/b.yaml", "on:\n  pull_request:\njobs:\n  plan:\n    runs-on: x\n")
		got := directFindings(deployContexts, []wfDoc{a, b})
		require.Len(t, got, 2, messages(got))
		assert.ElementsMatch(t, []string{"wf/a.yaml", "wf/b.yaml"}, []string{got[0].File, got[1].File})
	})

	t.Run("線の検証の workflow がデプロイブランチの ruleset の context を報告しても types を課さない", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/"+lineVerifyFile, "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n")
		for _, f := range directFindings([]requiredchecks.Context{{Name: "build", File: "r/deploy-admin.json"}}, []wfDoc{d}) {
			assert.NotContains(t, f.Message, "の types は")
		}
	})

	t.Run("対象の集合が違う ruleset が同じ context を required とすれば違反", func(t *testing.T) {
		t.Parallel()
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "r/lines.json"}, {Name: "build", File: "r/deploy-admin.json"}}, []wfDoc{ok})
		require.Len(t, got, 1)
		assert.Equal(t, "r/lines.json", got[0].File)
		assert.Contains(t, got[0].Message, "対象の集合が違う ruleset")
	})

	t.Run("報告する job 自身の違反も返す", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "wf/ci.yaml", "on:\n  pull_request:\njobs:\n  build:\n    name: Build\n    runs-on: x\n")
		got := directFindings([]requiredchecks.Context{{Name: "build", File: "r.json"}}, []wfDoc{d})
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "name: を置かないでください")
	})
}

func Test_directJobFindings(t *testing.T) {
	t.Parallel()

	findSet := func(t *testing.T, file, set, src string) []lintreport.Finding {
		t.Helper()
		d := parsed(t, file, src)
		for _, j := range d.jobs {
			if j.id == "build" {
				return directJobFindings("build", set, d, j)
			}
		}
		require.FailNow(t, "job build がありません")
		return nil
	}
	find := func(t *testing.T, file, src string) []lintreport.Finding {
		t.Helper()
		return findSet(t, file, setAny, src)
	}
	marked := func(set string) string {
		return "on:\n  pull_request:\n    branches: # branch-set: " + set + "\n      - 'admin'\njobs:\n  build:\n    runs-on: x\n"
	}

	for name, src := range map[string]string{
		"フィルタ無し":            "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n",
		"配列記法":              "on: [pull_request]\njobs:\n  build:\n    runs-on: x\n",
		"印の付いた branches":    marked("deploy"),
		"types は絞り込みとみなさない": "on:\n  pull_request:\n    types: [opened]\njobs:\n  build:\n    runs-on: x\n",
		"値が null":           "on:\n  pull_request: ~\njobs:\n  build:\n    runs-on: x\n",
		"値が空のマッピング":         "on:\n  pull_request: {}\njobs:\n  build:\n    runs-on: x\n",
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, find(t, "ci.yaml", src))
		})
	}

	t.Run("印の集合が ruleset の対象の集合と一致すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, findSet(t, "ci.yaml", setGate, marked(setGate)))
		assert.Empty(t, findSet(t, "ci.yaml", setDeployEnv, marked(setDeployEnv)))
	})

	for name, set := range map[string]string{
		"印の集合で表せない ruleset": setNone,
		"線の ruleset":        setGate,
		"デプロイブランチの ruleset": setDeployEnv,
	} {
		t.Run("branches が無ければ、"+name+"の context でも違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, findSet(t, "ci.yaml", set, "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n"))
		})
	}

	for name, c := range map[string]struct {
		set, src, want string
	}{
		"線の ruleset の context の印が ruleset": {setGate, marked("ruleset"), "`# branch-set: gate` にします（実際: ruleset）"},
		"デプロイブランチの context の印が deploy":     {setDeployEnv, marked("deploy"), "`# branch-set: deploy-env` にします（実際: deploy）"},
		"集合で表せない ruleset の context の印":     {setNone, marked(setGate), "印の集合で表せません"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := findSet(t, "ci.yaml", c.set, c.src)
			require.Len(t, got, 1)
			assert.Equal(t, 3, got[0].Line)
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	for name, c := range map[string]struct {
		src  string
		line int
		want string
	}{
		"reusable workflow を呼ぶ job":  {"on:\n  pull_request:\njobs:\n  build:\n    uses: ./.github/workflows/x.yaml\n", 5, "reusable workflow を呼んでいます"},
		"workflow_call を持つ workflow": {"on:\n  pull_request:\n  workflow_call:\njobs:\n  build:\n    runs-on: x\n", 3, "workflow_call を持っています"},
		"job の name:":                {"on:\n  pull_request:\njobs:\n  build:\n    name: Build\n    runs-on: x\n", 5, "name: を置かないでください"},
		"pull_request が無い":           {"on:\n  push:\njobs:\n  build:\n    runs-on: x\n", 1, "pull_request トリガーがありません"},
		"paths":                      {"on:\n  pull_request:\n    paths:\n      - x\njobs:\n  build:\n    runs-on: x\n", 3, "`paths` が残っています"},
		"paths-ignore":               {"on:\n  pull_request:\n    paths-ignore:\n      - x\njobs:\n  build:\n    runs-on: x\n", 3, "`paths-ignore` が残っています"},
		"branches-ignore は印があっても":    {"on:\n  pull_request:\n    branches-ignore: # branch-set: deploy\n      - x\njobs:\n  build:\n    runs-on: x\n", 3, "`branches-ignore` が残っています"},
		"印の無い branches":              {"on:\n  pull_request:\n    branches:\n      - main\njobs:\n  build:\n    runs-on: x\n", 3, "印 `# branch-set: <集合>`"},
		"印がほかの行にある branches":         {"on:\n  pull_request:\n    branches:\n      - main # branch-set: deploy\njobs:\n  build:\n    runs-on: x\n", 3, "印 `# branch-set: <集合>`"},
		"pull_request の値が空でないスカラー":   {"on:\n  pull_request: x\njobs:\n  build:\n    runs-on: x\n", 2, "pull_request の値を読めません"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			got := find(t, "ci.yaml", c.src)
			require.Len(t, got, 1)
			assert.Equal(t, "ci.yaml", got[0].File)
			assert.Equal(t, c.line, got[0].Line)
			assert.Contains(t, got[0].Message, "required context `build`")
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	t.Run("線の検証の workflow は pull_request を求めない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, find(t, "wf/"+lineVerifyFile, "on:\n  push:\njobs:\n  build:\n    runs-on: x\n"))
	})

	t.Run("線の検証の workflow でも uses: と name: は違反", func(t *testing.T) {
		t.Parallel()
		got := find(t, "wf/"+lineVerifyFile, "on:\n  push:\njobs:\n  build:\n    name: B\n    uses: ./x.yaml\n")
		require.Len(t, got, 2)
		assert.Contains(t, got[0].Message, "reusable workflow を呼んでいます")
		assert.Contains(t, got[1].Message, "name: を置かないでください")
	})
}

func Test_gateWorkflowFindings(t *testing.T) {
	t.Parallel()

	t.Run("call-* と判定の job が宣言と一致すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, gateWorkflowFindings(gateSpecAB(), parsed(t, "pr-gate.yaml", prGateSrc), "checks.json", nil))
	})

	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"call-* が0件": {
			withoutJob(withoutJob(prGateSrc, "call-a"), "call-b"),
			[]string{"検査 `a` を呼ぶ job `call-a` がありません", "検査 `b` を呼ぶ job `call-b` がありません", "call-* の job は 0 件、checks.json の検査は 2 件です"},
		},
		"宣言に無い検査を呼ぶ": {
			strings.Replace(prGateSrc, "  gate:\n", "  call-z:\n    uses: ./.github/workflows/z.yaml\n  gate:\n", 1),
			[]string{"job `call-z` は checks.json に無い検査を呼んでいます", "call-* の job は 3 件、checks.json の検査は 2 件です"},
		},
		"uses が別の workflow": {
			strings.Replace(prGateSrc, "./.github/workflows/b.yaml", "./.github/workflows/a.yaml", 1),
			[]string{"job `call-b` の uses: は `./.github/workflows/b.yaml` にします"},
		},
		"uses が無い": {
			strings.Replace(prGateSrc, "    uses: ./.github/workflows/b.yaml\n", "    runs-on: x\n", 1),
			[]string{"job `call-b` の uses: は `./.github/workflows/b.yaml` にします"},
		},
		"判定の job が無い": {
			withoutJob(prGateSrc, "gate"),
			[]string{"job `gate` は 1 件必要です（実際: 0）"},
		},
		"判定の job が2件": {
			prGateSrc + jobOf(prGateSrc, "gate"),
			[]string{"job `gate` は 1 件必要です（実際: 2）"},
		},
		"changes の job が無い": {
			withoutJob(prGateSrc, "changes"),
			[]string{"job `changes` は 1 件必要です（実際: 0）"},
		},
		"changes の job が2件": {
			strings.Replace(prGateSrc, "  call-a:\n", jobOf(prGateSrc, "changes")+"  call-a:\n", 1),
			[]string{"job `changes` は 1 件必要です（実際: 2）"},
		},
		"最上位に env: がある": {
			strings.Replace(prGateSrc, "jobs:\n", "env:\n  MAKEFLAGS: -n\njobs:\n", 1),
			[]string{"pr-gate.yaml の最上位に env: を置けません"},
		},
		"最上位に defaults: がある": {
			strings.Replace(prGateSrc, "jobs:\n", "defaults:\n  run:\n    shell: sh\njobs:\n", 1),
			[]string{"pr-gate.yaml の最上位に defaults: を置けません"},
		},
		"pull_request の types が edited を欠く": {
			strings.Replace(prGateSrc, ", edited]", "]", 1),
			[]string{"（無いもの: edited）"},
		},
		"changes の step の run: が違う": {
			strings.Replace(prGateSrc, "run: make ci-changes RUNNER_MODE=host", "run: make ci-changes RUNNER_MODE=host || true", 1),
			[]string{"job `changes` の判定の step の run: は `make ci-changes RUNNER_MODE=host` にします"},
		},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := gateWorkflowFindings(gateSpecAB(), parsed(t, "pr-gate.yaml", c.src), "checks.json", nil)
			require.Len(t, got, len(c.want))
			for i, w := range c.want {
				assert.Contains(t, got[i].Message, w)
			}
		})
	}

	t.Run("同じ id の call-* が2つあれば件数の差として現れる", func(t *testing.T) {
		t.Parallel()
		src := strings.Replace(prGateSrc, "  gate:\n", jobOf(prGateSrc, "call-a")+"  gate:\n", 1)
		got := gateWorkflowFindings(gateSpecAB(), parsed(t, "pr-gate.yaml", src), "checks.json", nil)
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "call-* の job は 3 件、checks.json の検査は 2 件です")
	})

	t.Run("判定の job の needs は fixed と call-* を合わせたものと突き合わせる", func(t *testing.T) {
		t.Parallel()
		src := strings.Replace(prGateSrc, "[changes, call-a, call-b]", "[call-a, call-b]", 1)
		got := gateWorkflowFindings(gateSpecAB(), parsed(t, "pr-gate.yaml", src), "checks.json", nil)
		assert.Contains(t, messages(got), "needs: に `changes` がありません")
	})
}

func Test_typesFindings(t *testing.T) {
	t.Parallel()

	find := func(t *testing.T, on string) []lintreport.Finding {
		t.Helper()
		return typesFindings(parsed(t, "wf/"+prGateFile, on+"jobs:\n  gate:\n    runs-on: x\n"), baseTypes)
	}

	for name, on := range map[string]string{
		"4つの types を並べる":    "on:\n  pull_request:\n    types: [opened, synchronize, reopened, edited]\n",
		"ほかの types を足してもよい": "on:\n  pull_request:\n    types: [edited, labeled, reopened, synchronize, opened]\n",
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, find(t, on))
		})
	}

	for name, c := range map[string]struct {
		on   string
		line int
		want string
	}{
		"types が無い（GitHub の既定は edited を含まない）": {"on:\n  pull_request:\n", 2, "（無いもの: opened, synchronize, reopened, edited）"},
		"edited が無い":         {"on:\n  pull_request:\n    types: [opened, synchronize, reopened]\n", 3, "（無いもの: edited）"},
		"単一値の types":         {"on:\n  pull_request:\n    types: edited\n", 3, "（無いもの: opened, synchronize, reopened）"},
		"pull_request が無い":   {"on:\n  push:\n", 1, "（無いもの: opened, synchronize, reopened, edited）"},
		"配列記法の pull_request": {"on: [pull_request]\n", 1, "（無いもの: opened, synchronize, reopened, edited）"},
		"types が null":       {"on:\n  pull_request:\n    types: ~\n", 3, "（無いもの: opened, synchronize, reopened, edited）"},
		"types が空配列":         {"on:\n  pull_request:\n    types: []\n", 3, "（無いもの: opened, synchronize, reopened, edited）"},
		"types が mapping":    {"on:\n  pull_request:\n    types:\n      edited: x\n", 3, "（無いもの: opened, synchronize, reopened, edited）"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := find(t, c.on)
			require.Len(t, got, 1)
			assert.Equal(t, "wf/"+prGateFile, got[0].File)
			assert.Equal(t, c.line, got[0].Line)
			assert.Contains(t, got[0].Message, "pr-gate.yaml の pull_request の types は opened, synchronize, reopened, edited を含めます")
			assert.Contains(t, got[0].Message, c.want)
		})
	}
}

func Test_hardenLines(t *testing.T) {
	t.Parallel()

	triple := strings.Join(harden.Render("        uses: "+harden.Action+"@x", nil), "\n") + "\n"
	src := "on: push\njobs:\n  other:\n    runs-on: x\n  gate:\n    runs-on: x\n    steps:\n" + triple + "      - run: make ci-gate RUNNER_MODE=host\n"
	d := parsed(t, "g.yaml", src)

	t.Run("job の先頭の生成した三つ組の行を返す", func(t *testing.T) {
		t.Parallel()
		got := hardenLines(d, "gate")
		recoveryRun := 8 + len(harden.Head()) + len(harden.Recovery())
		assert.True(t, got[recoveryRun], "回復の step の run: の行")
		assert.False(t, got[len(strings.Split(src, "\n"))-1], "判定の step の run: の行")
	})

	t.Run("三つ組の無い job と無い job は空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, hardenLines(d, "other"))
		assert.Empty(t, hardenLines(d, "missing"))
	})
}

func Test_rulesetSet(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		file, want string
	}{
		"線の ruleset は gate":              {"r/lines.json", setGate},
		"デプロイブランチの ruleset は deploy-env": {"r/deploy-admin.json", setDeployEnv},
		"common の ruleset は集合を持たない":      {"r/common.json", setNone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, rulesetSet(c.file))
		})
	}
}

func Test_linesRulesetFindings(t *testing.T) {
	t.Parallel()

	in := func(contexts ...requiredchecks.Context) gateInput {
		return gateInput{contexts: contexts, rulesetsDir: "r"}
	}

	t.Run("線の ruleset の required が gate だけなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, linesRulesetFindings(in(requiredchecks.Context{Name: "gate", File: "r/lines.json"}, requiredchecks.Context{Name: "x", File: "r/deploy-a.json"})))
	})

	for name, c := range map[string]struct {
		contexts []requiredchecks.Context
		want     string
	}{
		"線の ruleset に required が無い": {[]requiredchecks.Context{{Name: "x", File: "r/deploy-a.json"}}, "（実際: []）"},
		"gate でない context":          {[]requiredchecks.Context{{Name: "line-gate", File: "r/lines.json"}}, "（実際: [line-gate]）"},
		"gate のほかに context がある":     {[]requiredchecks.Context{{Name: "gate", File: "r/lines.json"}, {Name: "x", File: "r/lines.json"}}, "（実際: [gate, x]）"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := linesRulesetFindings(in(c.contexts...))
			require.Len(t, got, 1)
			assert.Equal(t, filepath.Join("r", linesRulesetFile), got[0].File)
			assert.Contains(t, got[0].Message, "`gate` の1つだけにします")
			assert.Contains(t, got[0].Message, c.want)
		})
	}
}

func Test_callerIf(t *testing.T) {
	t.Parallel()

	t.Run("取り消しでなければ、changes が success でないか run に名前が在るときに走る式を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "!cancelled() && (needs.changes.result != 'success' || contains(fromJSON(needs.changes.outputs.run), 'go-lint'))", callerIf("go-lint"))
	})
}

func Test_unwrapExpr(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		in, want string
	}{
		"前後の空白を除く":         {"  always()  ", "always()"},
		"全体を囲む ${{ }} を除く": {"${{ always() }}", "always()"},
		"囲みの内側の空白が無くても除く":  {" ${{a}} ", "a"},
		"空の値は空のまま":         {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, unwrapExpr(c.in))
		})
	}

	t.Run("2つの式を繋いだ値は、どちらか一方の式に縮めない", func(t *testing.T) {
		t.Parallel()
		got := unwrapExpr("${{ always() }} && ${{ failure() }}")
		assert.NotEqual(t, "always()", got)
		assert.NotEqual(t, "failure()", got)
	})
}

func Test_callerFindings(t *testing.T) {
	t.Parallel()

	gate := gateSpecAB()
	line := gateSpec{file: lineVerifyFile, job: lineGateJob, step: lineStep}
	c := declCheck("a", "a.yaml", checksdecl.ScopeTree, true)
	called := parsed(t, "a.yaml", "on:\n  workflow_call:\n    secrets:\n      TOKEN:\n        required: false\njobs:\n  a:\n    runs-on: x\n")
	ifA := "    if: ${{ !cancelled() && (needs.changes.result != 'success' || contains(fromJSON(needs.changes.outputs.run), 'a')) }}\n"
	job := func(t *testing.T, body string) wfJob {
		t.Helper()
		return parsed(t, "g.yaml", "on: push\njobs:\n  call-a:\n    uses: ./.github/workflows/a.yaml\n"+body).jobs[0]
	}

	for name, cs := range map[string]struct {
		spec gateSpec
		body string
	}{
		"gate の形":                 {gate, "    needs: changes\n" + ifA},
		"needs が配列の1要素":           {gate, "    needs: [changes]\n" + ifA},
		"宣言された secret を名指して渡す":    {gate, "    needs: changes\n" + ifA + "    secrets:\n      TOKEN: ${{ secrets.TOKEN }}\n"},
		"線の検証は needs も if: も持たない": {line, ""},
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, callerFindings(cs.spec, "g.yaml", job(t, cs.body), c, called))
		})
	}

	for name, cs := range map[string]struct {
		spec gateSpec
		body string
		want []string
	}{
		"with: を持つ":                {gate, "    needs: changes\n" + ifA + "    with:\n      x: y\n", []string{"with: を置けません"}},
		"secrets: inherit":         {gate, "    needs: changes\n" + ifA + "    secrets: inherit\n", []string{"inherit は使えません"}},
		"宣言の無い secret を渡す":         {gate, "    needs: changes\n" + ifA + "    secrets:\n      OTHER: ${{ secrets.OTHER }}\n", []string{"`OTHER` は、呼ばれる workflow の workflow_call.secrets に宣言がありません"}},
		"secret に式でない値を渡す":         {gate, "    needs: changes\n" + ifA + "    secrets:\n      TOKEN: literal\n", []string{"`TOKEN` の値は `${{ secrets.<名前> }}` にします"}},
		"secret に加工した値を渡す":         {gate, "    needs: changes\n" + ifA + "    secrets:\n      TOKEN: ${{ secrets.TOKEN || 'x' }}\n", []string{"`TOKEN` の値は"}},
		"if: が無い":                  {gate, "    needs: changes\n", []string{"if: がありません"}},
		"if: が別の検査の名前を見る":          {gate, "    needs: changes\n" + strings.Replace(ifA, "'a'", "'b'", 1), []string{"if: は `${{ !cancelled()"}},
		"if: が fail open しない":      {gate, "    needs: changes\n    if: ${{ contains(fromJSON(needs.changes.outputs.run), 'a') }}\n", []string{"if: は `${{ !cancelled()"}},
		"if: に条件を足す":               {gate, "    needs: changes\n" + strings.Replace(ifA, " }}", " && false }}", 1), []string{"if: は `${{ !cancelled()"}},
		"needs が無い":                {gate, ifA, []string{"needs: がありません"}},
		"needs がほかの job も持つ":       {gate, "    needs: [changes, call-b]\n" + ifA, []string{"needs: は `changes` だけにします"}},
		"needs が別の job":            {gate, "    needs: call-b\n" + ifA, []string{"needs: は `changes` だけにします"}},
		"needs が空の配列":              {gate, "    needs: []\n" + ifA, []string{"needs: は `changes` だけにします"}},
		"線の検証の call-* が if: を持つ":   {line, "    if: always()\n", []string{"線の検証は検査を path で絞らず"}},
		"線の検証の call-* が with: を持つ": {line, "    with:\n      x: y\n", []string{"with: を置けません"}},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := callerFindings(cs.spec, "g.yaml", job(t, cs.body), c, called)
			require.Len(t, got, len(cs.want))
			for i, w := range cs.want {
				assert.Equal(t, "g.yaml", got[i].File)
				assert.Contains(t, got[i].Message, "job `call-a` ")
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_secretsFindings(t *testing.T) {
	t.Parallel()

	called := parsed(t, "a.yaml", "on:\n  workflow_call:\n    secrets:\n      TOKEN:\n        required: false\njobs:\n  a:\n    runs-on: x\n")
	find := func(t *testing.T, value string, called wfDoc) []lintreport.Finding {
		t.Helper()
		m := yamlNode(t, "secrets: "+value)
		return secretsFindings("call-a", "g.yaml", m.Content[0], m.Content[1], called)
	}

	t.Run("宣言された名前へ secret を1つずつ渡すなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, find(t, "{TOKEN: '${{ secrets.TOKEN }}'}", called))
		assert.Empty(t, find(t, "{TOKEN: '${{ secrets.OTHER_NAME }}'}", called))
		assert.Empty(t, find(t, "{}", called))
	})

	t.Run("ブロックスカラーの値は末尾の改行を除いて読む", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, find(t, "\n  TOKEN: |\n    ${{ secrets.TOKEN }}\n", called))
	})

	for name, c := range map[string]struct {
		value  string
		called wfDoc
		want   []string
	}{
		"inherit": {"inherit", called, []string{"inherit は使えません"}},
		"配列":      {"[TOKEN]", called, []string{"mapping にします"}},
		"呼ばれる側に workflow_call.secrets が無い": {"{TOKEN: '${{ secrets.TOKEN }}'}", parsed(t, "b.yaml", "on:\n  workflow_call:\njobs:\n  b:\n    runs-on: x\n"), []string{"宣言がありません"}},
		"呼ばれる workflow が無い":                {"{TOKEN: '${{ secrets.TOKEN }}'}", wfDoc{}, []string{"宣言がありません"}},
		"値が mapping":                       {"{TOKEN: {a: b}}", called, []string{"の値は"}},
		"値が github の context":              {"{TOKEN: '${{ github.token }}'}", called, []string{"の値は"}},
		"宣言の無い名前と式でない値":                    {"{X: y}", called, []string{"`X` は、呼ばれる workflow", "`X` の値は"}},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := find(t, c.value, c.called)
			require.Len(t, got, len(c.want))
			for i, w := range c.want {
				assert.Contains(t, got[i].Message, "job `call-a` の secrets: ")
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_stepFindings(t *testing.T) {
	t.Parallel()

	judgeStep := "      - env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: make ci-gate RUNNER_MODE=host\n"
	triple := strings.Join(harden.Render("        uses: "+harden.Action+"@x", nil), "\n") + "\n"
	find := func(t *testing.T, body string, s stepSpec) []lintreport.Finding {
		t.Helper()
		d := parsed(t, "g.yaml", "on: push\njobs:\n  gate:\n    runs-on: x\n"+body)
		return stepFindings("gate", d, d.jobs[0], s)
	}
	steps := func(extra ...string) string { return "    steps:\n" + strings.Join(extra, "") }

	t.Run("違反は違反の key の行と、step の行に付く", func(t *testing.T) {
		t.Parallel()
		got := find(t, "    env:\n      A: b\n"+steps("      - shell: sh\n        env:\n          NEEDS: x\n        run: make ci-gate RUNNER_MODE=host\n"), gateStep)
		lines := make([]int, 0, len(got))
		for _, f := range got {
			lines = append(lines, f.Line)
		}
		assert.ElementsMatch(t, []int{5, 8, 8}, lines)
	})

	t.Run("run: が違えば run: の行、判定の step が無ければ job の行に付く", func(t *testing.T) {
		t.Parallel()
		got := find(t, steps("      - env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: make ci-gate RUNNER_MODE=host || true\n"), gateStep)
		require.Len(t, got, 1)
		assert.Equal(t, 8, got[0].Line)
		got = find(t, steps("      - uses: actions/checkout@x\n"), gateStep)
		require.Len(t, got, 1)
		assert.Equal(t, 3, got[0].Line)
	})

	for name, c := range map[string]struct {
		body string
		spec stepSpec
	}{
		"判定の step が1つ":                         {steps("      - uses: actions/checkout@x\n", judgeStep), gateStep},
		"判定の step の後ろの step は run: を持てる":       {steps(judgeStep, "      - continue-on-error: true\n        run: sleep 1\n"), gateStep},
		"run: の前後の空白は字面の差にしない":                 {steps("      - env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: |\n          make ci-gate RUNNER_MODE=host\n"), gateStep},
		"判定の step が name と base の env を持つ":     {steps("      - name: Judge\n        env:\n          NEEDS: ${{ toJSON(needs) }}\n          BASE_SHA: a\n          HEAD_SHA: b\n          BASE_REF: c\n        run: make ci-gate RUNNER_MODE=host\n"), gateStep},
		"needs を課さない changes の step は id を持てる": {steps("      - id: changes\n        env:\n          BASE_SHA: a\n        run: make ci-changes RUNNER_MODE=host\n"), changesStep},
		"前に生成した bullfrog の三つ組がある":              {steps(triple, "      - uses: actions/checkout@x\n", judgeStep), gateStep},
		"線の検証の判定の step":                        {steps("      - env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: make ci-line-gate RUNNER_MODE=host\n"), lineStep},
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, find(t, c.body, c.spec))
		})
	}

	for name, c := range map[string]struct {
		body string
		spec stepSpec
		want []string
	}{
		"steps が無い":                      {"", gateStep, []string{"steps の一覧がありません"}},
		"steps が一覧でない":                   {"    steps: x\n", gateStep, []string{"steps の一覧がありません"}},
		"判定の step が無い":                   {steps("      - uses: actions/checkout@x\n"), gateStep, []string{"（実際: 0）"}},
		"判定の step が2つ":                   {steps(judgeStep, judgeStep), gateStep, []string{"（実際: 2）"}},
		"別の入口を起動する step が並ぶ":             {steps(judgeStep, "      - run: make ci-changes RUNNER_MODE=host\n"), gateStep, []string{"（実際: 2）"}},
		"|| で失敗を打ち消す":                    {steps(strings.Replace(judgeStep, "RUNNER_MODE=host", "RUNNER_MODE=host || true", 1)), gateStep, []string{"run: は `make ci-gate RUNNER_MODE=host` にします"}},
		"; で後続を足す":                       {steps(strings.Replace(judgeStep, "RUNNER_MODE=host", "RUNNER_MODE=host; exit 0", 1)), gateStep, []string{"run: は `make ci-gate RUNNER_MODE=host` にします"}},
		"別の入口を判定に使う":                     {steps(strings.Replace(judgeStep, "ci-gate", "ci-line-gate", 1)), gateStep, []string{"run: は `make ci-gate RUNNER_MODE=host` にします"}},
		"判定の step が continue-on-error":   {steps("      - continue-on-error: true\n        " + strings.TrimPrefix(judgeStep, "      - ")), gateStep, []string{"continue-on-error: を置けません"}},
		"判定の step が if:":                 {steps("      - if: false\n        " + strings.TrimPrefix(judgeStep, "      - ")), gateStep, []string{"if: を置けません"}},
		"判定の step が shell:":              {steps("      - shell: bash -c 'exit 0' {0}\n        " + strings.TrimPrefix(judgeStep, "      - ")), gateStep, []string{"判定の step に shell: を置けません"}},
		"判定の step が working-directory:":  {steps("      - working-directory: x\n        " + strings.TrimPrefix(judgeStep, "      - ")), gateStep, []string{"判定の step に working-directory: を置けません"}},
		"changes でない判定の step が id:":      {steps("      - id: judge\n        " + strings.TrimPrefix(judgeStep, "      - ")), gateStep, []string{"判定の step に id: を置けません"}},
		"判定の step の env に MAKEFLAGS":     {steps(strings.Replace(judgeStep, "        run:", "          MAKEFLAGS: -n\n        run:", 1)), gateStep, []string{"env に `MAKEFLAGS` を置けません"}},
		"線の検証の判定の step の env に BASE_SHA": {steps("      - env:\n          NEEDS: ${{ toJSON(needs) }}\n          BASE_SHA: a\n        run: make ci-line-gate RUNNER_MODE=host\n"), lineStep, []string{"env に `BASE_SHA` を置けません"}},
		"changes の step の env に NEEDS":   {steps("      - id: changes\n        env:\n          NEEDS: x\n        run: make ci-changes RUNNER_MODE=host\n"), changesStep, []string{"env に `NEEDS` を置けません"}},
		"判定の step の env が mapping でない":   {steps("      - env: x\n        run: make ci-changes RUNNER_MODE=host\n"), changesStep, []string{"env: を読めません"}},
		"job が continue-on-error":        {"    continue-on-error: true\n" + steps(judgeStep), gateStep, []string{"job `gate` に continue-on-error を置けません"}},
		"job が env:":                     {"    env:\n      MAKEFLAGS: -n\n" + steps(judgeStep), gateStep, []string{"job `gate` に env: を置けません"}},
		"job が defaults:":                {"    defaults:\n      run:\n        shell: sh\n" + steps(judgeStep), gateStep, []string{"job `gate` に defaults: を置けません"}},
		"job が container:":               {"    container: alpine\n" + steps(judgeStep), gateStep, []string{"job `gate` に container: を置けません"}},
		"判定の step より前の run:":             {steps("      - run: echo MAKEFLAGS=-n >> \"$GITHUB_ENV\"\n", judgeStep), gateStep, []string{"判定の step より前の step に run: を置けません"}},
		"三つ組より前の run:":                   {steps("      - run: echo x\n", triple, judgeStep), gateStep, []string{"判定の step より前の step に run: を置けません", "判定の step より前の step に run: を置けません"}},
		"生成と違う回復の step の run:":           {steps(strings.Replace(triple, harden.RecoveryScript()[1], harden.RecoveryScript()[1]+" && echo MAKEFLAGS=-n >> \"$GITHUB_ENV\"", 1), judgeStep), gateStep, []string{"判定の step より前の step に run: を置けません"}},
		"NEEDS が無い":                      {steps("      - run: make ci-gate RUNNER_MODE=host\n"), gateStep, []string{"NEEDS は `${{ toJSON(needs) }}` にします"}},
		"NEEDS が別の値":                     {steps(strings.Replace(judgeStep, "toJSON(needs)", "'{}'", 1)), gateStep, []string{"NEEDS は `${{ toJSON(needs) }}` にします"}},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := find(t, c.body, c.spec)
			require.Len(t, got, len(c.want), messages(got))
			for i, w := range c.want {
				assert.Equal(t, "g.yaml", got[i].File)
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_judgeFindings(t *testing.T) {
	t.Parallel()

	judge := func(t *testing.T, body string) wfJob {
		t.Helper()
		return parsed(t, "g.yaml", "on: push\njobs:\n  gate:\n"+body).jobs[0]
	}
	want := []string{"changes", "call-a"}

	for name, body := range map[string]string{
		"配列の needs と always()":       "    needs: [changes, call-a]\n    if: always()\n",
		"${{ always() }} も always()": "    needs: [call-a, changes]\n    if: ${{ always() }}\n",
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, judgeFindings("gate", "g.yaml", judge(t, body), want))
		})
	}

	t.Run("単一値の needs を読む", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, judgeFindings("gate", "g.yaml", judge(t, "    needs: call-a\n    if: always()\n"), []string{"call-a"}))
	})

	for name, c := range map[string]struct {
		body string
		want []string
	}{
		"if: が無い":            {"    needs: [changes, call-a]\n", []string{"if: がありません"}},
		"if: が always() でない": {"    needs: [changes, call-a]\n    if: success()\n", []string{"if: は always() にします"}},
		"always() にほかの条件を足す": {"    needs: [changes, call-a]\n    if: always() && github.event_name == 'push'\n", []string{"if: は always() にします"}},
		"needs が無い":          {"    if: always()\n", []string{"needs: がありません"}},
		"needs が読めない":        {"    needs: {a: b}\n    if: always()\n", []string{"needs: を job の id の一覧として読めません"}},
		"needs が欠ける":         {"    needs: [changes]\n    if: always()\n", []string{"needs: に `call-a` がありません", "needs: は 1 件、宣言から導かれる job は 2 件です"}},
		"needs が余る":          {"    needs: [changes, call-a, call-z]\n    if: always()\n", []string{"`call-z` は宣言から導かれない job です", "needs: は 3 件、宣言から導かれる job は 2 件です"}},
		"needs が重複する":        {"    needs: [changes, call-a, call-a]\n    if: always()\n", []string{"needs: は 3 件、宣言から導かれる job は 2 件です"}},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := judgeFindings("gate", "g.yaml", judge(t, c.body), want)
			require.Len(t, got, len(c.want))
			for i, w := range c.want {
				assert.Equal(t, "g.yaml", got[i].File)
				assert.Contains(t, got[i].Message, "job `gate` ")
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_isAlways(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"always() そのもの":              {"always()", true},
		"引用符の中の前後の空白は問わない":           {"' always() '", true},
		"${{ }} で囲んだ always()":       {"${{ always() }}", true},
		"空白の無い ${{ }} の always()":    {"${{always()}}", true},
		"二重引用符の中の ${{ }} の always()": {"\"${{ always() }} \"", true},
		"別の関数":                      {"success()", false},
		"always() に条件を足す":           {"always() && true", false},
		"${{ always() }} の後ろに条件を足す": {"${{ always() }} && true", false},
		"${{ }} の中で条件を足す":           {"${{ always() || failure() }}", false},
		"配列":                        {"[always()]", false},
		"取り消しだけを除く式":                {"${{ !cancelled() }}", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, isAlways(yamlNode(t, "v: "+c.src).Content[1]))
		})
	}

	t.Run("nil は always() ではない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, isAlways(nil))
	})
}

func Test_needsOf(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src    string
		want   []string
		wantOK bool
	}{
		"単一値":      {"a", []string{"a"}, true},
		"配列":       {"[a, b]", []string{"a", "b"}, true},
		"空の配列":     {"[]", []string{}, true},
		"配列の要素が配列": {"[[a]]", nil, false},
		"マッピング":    {"{a: b}", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok := needsOf(yamlNode(t, "v: "+c.src).Content[1])
			assert.Equal(t, c.wantOK, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_lineVerifyTriggerFindings(t *testing.T) {
	t.Parallel()

	find := func(t *testing.T, on string) []lintreport.Finding {
		t.Helper()
		return lineVerifyTriggerFindings(parsed(t, lineVerifyFile, on+"jobs:\n  line-gate:\n    runs-on: x\n"))
	}

	for name, on := range map[string]string{
		"push だけ":        "on:\n  push:\n",
		"印の付いた branches": "on:\n  push:\n    branches: # branch-set: lines\n      - 'main'\n",
		"単一値の push":      "on: push\n",
		"push の値が null":  "on:\n  push: ~\n",
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, find(t, on))
		})
	}

	for name, c := range map[string]struct {
		on   string
		want []string
	}{
		"pull_request でも起動する":     {"on:\n  push:\n  pull_request:\n", []string{"push のほかのイベント（pull_request）"}},
		"push が無い":                {"on:\n  workflow_dispatch:\n", []string{"push のほかのイベント（workflow_dispatch）", "push トリガーがありません"}},
		"push を paths で絞る":        {"on:\n  push:\n    paths:\n      - x\n", []string{"`paths` があります"}},
		"push を paths-ignore で絞る": {"on:\n  push:\n    paths-ignore:\n      - x\n", []string{"`paths-ignore` があります"}},
		"push の値が空でないスカラー":        {"on:\n  push: x\n", []string{"push の値を読めません"}},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := find(t, c.on)
			require.Len(t, got, len(c.want))
			for i, w := range c.want {
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_calledFindings(t *testing.T) {
	t.Parallel()

	ok := parsed(t, "wf/a.yaml", "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n")
	withPR := parsed(t, "wf/a.yaml", "on:\n  pull_request:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n")
	in := gateInput{
		decl:       checksdecl.Decl{Checks: []checksdecl.Check{declCheck("a", "a.yaml", checksdecl.ScopeTree, true), declCheck("a2", "a.yaml", checksdecl.ScopeChange, true)}},
		checksPath: "checks.json", workflowsDir: "wf",
	}

	t.Run("同じ workflow を名指す検査が2つあっても1度だけ検査する", func(t *testing.T) {
		t.Parallel()
		got := calledFindings(in, map[string]wfDoc{"a.yaml": withPR}, nil)
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "pull_request で起動します")
	})

	t.Run("workflow が無ければ宣言の側へ報告する", func(t *testing.T) {
		t.Parallel()
		got := calledFindings(in, map[string]wfDoc{}, nil)
		require.Len(t, got, 1)
		assert.Equal(t, "checks.json", got[0].File)
		assert.Contains(t, got[0].Message, "検査 `a` の workflow `a.yaml` が wf にありません")
	})

	t.Run("解釈できなかった workflow は無いとは報告しない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, calledFindings(in, map[string]wfDoc{}, map[string]bool{"a.yaml": true}))
	})

	t.Run("workflow_call だけで起動する workflow は違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, calledFindings(in, map[string]wfDoc{"a.yaml": ok}, nil))
	})
}

func Test_calledWorkflowFindings(t *testing.T) {
	t.Parallel()

	const job = "jobs:\n  a:\n    runs-on: x\n"

	for name, src := range map[string]string{
		"workflow_call だけで起動し、if: と concurrency を持たない": "on:\n  workflow_call:\n" + job,
		"step の if: は問わない":                             "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n    steps:\n      - if: github.event_name == 'pull_request'\n",
		"job の if: が always()":                         "on: workflow_call\njobs:\n  a:\n    if: always()\n    runs-on: x\n",
		"job の if: が ${{ always() }}":                  "on: workflow_call\njobs:\n  a:\n    if: ${{ always() }}\n    runs-on: x\n",
		"push・schedule・workflow_dispatch でも起動する":       "on:\n  workflow_call:\n  push:\n  schedule:\n    - cron: '0 0 * * 1'\n  workflow_dispatch:\n" + job,
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, calledWorkflowFindings(parsed(t, "a.yaml", src)))
		})
	}

	for name, c := range map[string]struct {
		src  string
		line int
		want string
	}{
		"workflow_call が無い":                          {"on:\n  push:\n" + job, 1, "workflow_call トリガーがありません"},
		"pull_request で起動する":                         {"on:\n  workflow_call:\n  pull_request:\n" + job, 3, "pull_request で起動します"},
		"配列記法で pull_request を持つ":                     {"on: [pull_request, workflow_call]\n" + job, 1, "pull_request で起動します"},
		"引用符付きの on キーで pull_request を持つ":             {"\"on\":\n  workflow_call:\n  pull_request:\n" + job, 3, "pull_request で起動します"},
		"フロー記法の mapping で pull_request を持つ":          {"on: {pull_request: {}, workflow_call: {}}\n" + job, 1, "pull_request で起動します"},
		"job の if: が always() でない":                   {"on: workflow_call\njobs:\n  a:\n    if: x\n    runs-on: x\n", 4, "job `a` の if: が always() ではありません"},
		"job の if: が always() に条件を足す":                {"on: workflow_call\njobs:\n  a:\n    if: always() && github.event_name == 'pull_request'\n    runs-on: x\n", 4, "job `a` の if: が always() ではありません"},
		"job の if: が !cancelled()":                   {"on: workflow_call\njobs:\n  a:\n    if: ${{ !cancelled() }}\n    runs-on: x\n", 4, "job `a` の if: が always() ではありません"},
		"job の if: が ${{ always() }} の後ろに条件を足す":      {"on: workflow_call\njobs:\n  a:\n    if: ${{ always() }} && x\n    runs-on: x\n", 4, "job `a` の if: が always() ではありません"},
		"job の if: の値がスカラーでない":                       {"on: workflow_call\njobs:\n  a:\n    if: [always()]\n    runs-on: x\n", 4, "job `a` の if: が always() ではありません"},
		"workflow の concurrency の mapping":           {"on: workflow_call\nconcurrency:\n  group: a-${{ github.ref }}\n" + job, 2, "workflow が concurrency を持っています"},
		"workflow の concurrency の group の無い mapping": {"on: workflow_call\nconcurrency:\n  cancel-in-progress: true\n" + job, 2, "workflow が concurrency を持っています"},
		"workflow の concurrency の単一値":                {"on: workflow_call\nconcurrency: a\n" + job, 2, "workflow が concurrency を持っています"},
		"workflow の concurrency の値が空":                {"on: workflow_call\nconcurrency:\n" + job, 2, "workflow が concurrency を持っています"},
		"job の concurrency の mapping":                {"on: workflow_call\njobs:\n  a:\n    concurrency:\n      group: x\n    runs-on: x\n", 4, "job `a` が concurrency を持っています"},
		"job の concurrency の単一値":                     {"on: workflow_call\njobs:\n  a:\n    concurrency: x-${{ github.job }}\n    runs-on: x\n", 4, "job `a` が concurrency を持っています"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := calledWorkflowFindings(parsed(t, "a.yaml", c.src))
			require.Len(t, got, 1, messages(got))
			assert.Equal(t, "a.yaml", got[0].File)
			assert.Equal(t, c.line, got[0].Line)
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	t.Run("単一値記法の pull_request だけで起動するなら、workflow_call の欠落と pull_request の2件の違反", func(t *testing.T) {
		t.Parallel()
		got := calledWorkflowFindings(parsed(t, "a.yaml", "on: pull_request\n"+job))
		require.Len(t, got, 2, messages(got))
		assert.Contains(t, messages(got), "workflow_call トリガーがありません")
		assert.Contains(t, messages(got), "pull_request で起動します")
	})
}

func Test_collisionFindings(t *testing.T) {
	t.Parallel()

	jobs := func(t *testing.T, file string, ids ...string) wfDoc {
		t.Helper()
		var src strings.Builder
		src.WriteString("on: push\njobs:\n")
		for _, id := range ids {
			src.WriteString("  " + id + ":\n    runs-on: x\n")
		}
		return parsed(t, file, src.String())
	}
	contexts := map[string]bool{"call-x": true, "gate": true}

	t.Run("gate と line-gate がそれぞれの workflow に在り、call-* が context と重ならなければ違反0件", func(t *testing.T) {
		t.Parallel()
		docs := []wfDoc{jobs(t, "wf/"+prGateFile, "gate", "call-a"), jobs(t, "wf/"+lineVerifyFile, "line-gate", "call-a")}
		assert.Empty(t, collisionFindings(docs, contexts))
	})

	for name, c := range map[string]struct {
		doc  func(t *testing.T) wfDoc
		want string
	}{
		"gate が pr-gate.yaml の外にある":          {func(t *testing.T) wfDoc { return jobs(t, "wf/ci.yaml", "gate") }, "`gate` は pr-gate.yaml の外に置けません"},
		"line-gate が line-verify.yaml の外にある": {func(t *testing.T) wfDoc { return jobs(t, "wf/"+prGateFile, "line-gate") }, "`line-gate` は line-verify.yaml の外に置けません"},
		"call-* が context と同じ名前":             {func(t *testing.T) wfDoc { return jobs(t, "wf/ci.yaml", "call-x") }, "`call-x` が ruleset の required context と同じ名前です"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := collisionFindings([]wfDoc{c.doc(t)}, contexts)
			require.Len(t, got, 1)
			assert.Equal(t, 3, got[0].Line)
			assert.Contains(t, got[0].Message, c.want)
		})
	}

	t.Run("call- で始まらない job は context と同じ名前でも衝突にしない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, collisionFindings([]wfDoc{jobs(t, "wf/ci.yaml", "x")}, map[string]bool{"x": true}))
	})
}

func sandboxDoc(t *testing.T, from, to string) wfDoc {
	t.Helper()
	tree := sandboxfixture.New()
	if from != "" {
		tree = tree.Replace(t, sandboxfixture.SandboxWorkflow, from, to)
	}
	return parsed(t, sandboxfixture.SandboxWorkflow, tree[sandboxfixture.SandboxWorkflow])
}

func Test_sandboxJudgeFindings(t *testing.T) {
	t.Parallel()

	t.Run("判定の job が apply の job のすべてを待ち、make ci-needs-judge だけで判定すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, messages(sandboxJudgeFindings([]wfDoc{sandboxDoc(t, "", "")}, fixtureDownload(t))))
	})

	// 判定の step より前に置ける run: は、go-modules の action の正本とちょうど同じ download の step だけである。
	for name, c := range map[string]struct{ from, to string }{
		"download の step の本文を1文字変える":   {"          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply", "          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 0\n      - name: Judge the sandbox apply"},
		"download の step の env の値を変える": {"          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply", "          DELAY_SECONDS: \"1\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply"},
		"download の step の env に名前を足す": {"          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply", "          DELAY_SECONDS: \"15\"\n          BASH_ENV: /tmp/x\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply"},
		"download の step に if: を置く":    {"        shell: bash\n        env:\n          ATTEMPTS: \"4\"\n          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply", "        if: false\n        shell: bash\n        env:\n          ATTEMPTS: \"4\"\n          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Judge the sandbox apply"},
		"判定の step より前に別の run: を足す":     {"      - name: Judge the sandbox apply", "      - run: echo x >> \"$GITHUB_ENV\"\n      - name: Judge the sandbox apply"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(sandboxJudgeFindings([]wfDoc{sandboxDoc(t, c.from, c.to)}, fixtureDownload(t))), "判定の step より前の step に run: を置けません")
		})
	}

	t.Run("download の step の正本を読まなければ、判定の job の download の step も違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(sandboxJudgeFindings([]wfDoc{sandboxDoc(t, "", "")}, gomodules.Download{})), "判定の step より前の step に run: を置けません")
	})

	t.Run("判定の job の無い workflow は対象にしない", func(t *testing.T) {
		t.Parallel()
		d := sandboxDoc(t, "  sandbox-apply:\n", "  other-judge:\n")
		assert.Empty(t, sandboxJudgeFindings([]wfDoc{d}, fixtureDownload(t)))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"needs から apply の job を1つ外す":      {"    needs: [apply-sandbox-identity, apply-sandbox-workload]\n    if: ${{ always() }}", "    needs: [apply-sandbox-workload]\n    if: ${{ always() }}", "の needs: に `apply-sandbox-identity` がありません"},
		"needs に apply でない job を置く":       {"    needs: [apply-sandbox-identity, apply-sandbox-workload]\n    if: ${{ always() }}", "    needs: [apply-sandbox-identity, apply-sandbox-workload, sandbox-source-check]\n    if: ${{ always() }}", "の needs: の `sandbox-source-check` は宣言から導かれない job です"},
		"if: が always() でない":              {"    if: ${{ always() }}\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          ref: ${{ github.event.pull_request.base.sha }}", "    if: ${{ !cancelled() }}\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          ref: ${{ github.event.pull_request.base.sha }}", "の if: は always() にします"},
		"判定の step が gate の入口を起動する":        {"run: make ci-needs-judge RUNNER_MODE=host", "run: make ci-gate RUNNER_MODE=host", "の判定の step の run: は `make ci-needs-judge RUNNER_MODE=host` にします"},
		"判定の step に後続のコマンドを置く":            {"run: make ci-needs-judge RUNNER_MODE=host", "run: make ci-needs-judge RUNNER_MODE=host || true", "の判定の step の run: は"},
		"判定の step が NEEDS を渡さない":          {"          NEEDS: ${{ toJSON(needs) }}\n        run: make ci-needs-judge", "          NEEDS: x\n        run: make ci-needs-judge", "の env の NEEDS は"},
		"判定の job に continue-on-error を置く": {"  sandbox-apply:\n", "  sandbox-apply:\n    continue-on-error: true\n", "continue-on-error を置けません"},
		"判定の job に if: が無い":               {"    needs: [apply-sandbox-identity, apply-sandbox-workload]\n    if: ${{ always() }}\n", "    needs: [apply-sandbox-identity, apply-sandbox-workload]\n", "に if: がありません"},
		"判定の job に needs: が無い":            {"    needs: [apply-sandbox-identity, apply-sandbox-workload]\n    if: ${{ always() }}\n", "    if: ${{ always() }}\n", "に needs: がありません"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(sandboxJudgeFindings([]wfDoc{sandboxDoc(t, c.from, c.to)}, fixtureDownload(t))), c.want)
		})
	}

	// 判定する対象が無い判定の job は、何も見ずに合格を報告する。
	t.Run("同じ workflow に apply の job が無ければ違反", func(t *testing.T) {
		t.Parallel()
		d := parsed(t, "x.yaml", "on:\n  pull_request:\njobs:\n  sandbox-apply:\n    if: ${{ always() }}\n    runs-on: x\n    steps:\n      - env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: make ci-needs-judge RUNNER_MODE=host\n")
		assert.Equal(t, "job `sandbox-apply` の workflow に apply の job（make ci-apply-*）がありません。判定する対象がありません", messages(sandboxJudgeFindings([]wfDoc{d}, fixtureDownload(t))))
	})
}

func Test_runsApply(t *testing.T) {
	t.Parallel()

	t.Run("sandbox の木では apply の入口を起動する job だけが apply の job", func(t *testing.T) {
		t.Parallel()
		d := sandboxDoc(t, "", "")
		got := map[string]bool{}
		for _, j := range d.jobs {
			got[j.id] = runsApply(j)
		}
		assert.Equal(t, map[string]bool{
			"sandbox-source-check": false, "sandbox-infra-code-gate": false, "sandbox-resource-order-check": false, "sandbox-layer-check": false,
			"sandbox-root-check": false, "apply-sandbox-identity": true, "apply-sandbox-workload": true, "sandbox-apply": false,
		}, got)
	})

	t.Run("steps の無い job は apply の job でない", func(t *testing.T) {
		t.Parallel()
		j := parsed(t, "x.yaml", "on:\n  push:\njobs:\n  a:\n    uses: ./.github/workflows/x.yaml\n").jobs[0]
		assert.False(t, runsApply(j))
	})

	t.Run("run: のシェルのコメントの行にだけ入口があれば apply の job でない", func(t *testing.T) {
		t.Parallel()
		j := parsed(t, "x.yaml", "on:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          # make ci-apply-x\n          echo ok\n").jobs[0]
		assert.False(t, runsApply(j))
	})

	t.Run("コメントの行の後に入口があれば apply の job", func(t *testing.T) {
		t.Parallel()
		j := parsed(t, "x.yaml", "on:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          # apply\n          make ci-apply-x\n").jobs[0]
		assert.True(t, runsApply(j))
	})
}

// fixtureDownload は、共有の fixture の go-modules の action から download の step の正本を読む。
func fixtureDownload(t *testing.T) gomodules.Download {
	t.Helper()
	root := sandboxfixture.Write(t, sandboxfixture.New())
	d, err := gomodules.Read(filepath.Join(root, sandboxfixture.GoModulesAction))
	require.NoError(t, err)
	return d
}
