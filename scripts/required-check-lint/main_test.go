package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/checksdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gomodules"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/requiredchecks"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/sandboxfixture"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

func TestMain(m *testing.M) {
	os.Exit(testenv.RunGitIsolated(m))
}

func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
	return root
}

var errListFixture = xerrors.New("一覧を得られません")

// editorconfig-checker-disable -- raw string の fixture は埋め込んだ YAML / シェルの字下げを持つ。撤回: fixture を外部ファイルへ移したとき

// validTree は、すべての不変条件を満たす最小の木。ケースは、ここから1か所だけを差し替える。
func validTree() map[string]string {
	return map[string]string{
		"rulesets/common.json":       `{"rules": [{"type": "deletion"}]}`,
		"rulesets/lines.json":        `{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "gate"}]}}]}`,
		"rulesets/deploy-admin.json": `{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "deploy-source-check"}, {"context": "line-gate"}]}}]}`,
		"checks.json": `{"checks": [
  {"name": "a", "workflow": "a.yaml", "paths": [], "scope": "tree", "required": true},
  {"name": "b", "workflow": "b.yaml", "paths": ["x/**"], "scope": "change", "required": true}
]}`,
		"wf/pr-gate.yaml": `on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: # branch-set: gate
      - 'main'
jobs:
  changes:
    runs-on: x
    steps:
      - run: make ci-changes RUNNER_MODE=host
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
    if: ${{ always() }}
    runs-on: x
    steps:
      - env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-gate RUNNER_MODE=host
`,
		"wf/line-verify.yaml": `on:
  push:
    branches: # branch-set: lines
      - 'main'
jobs:
  call-a:
    uses: ./.github/workflows/a.yaml
  line-gate:
    needs: [call-a]
    if: always()
    runs-on: x
    steps:
      - env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-line-gate RUNNER_MODE=host
`,
		"wf/deploy-gate.yaml": `on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: # branch-set: deploy-env
      - 'admin'
jobs:
  deploy-source-check:
    runs-on: x
`,
		"wf/a.yaml": "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n",
		"wf/b.yaml": "on:\n  workflow_call:\njobs:\n  b:\n    runs-on: x\n",
	}
}

// editorconfig-checker-enable

// treeWith は validTree の写しに files を重ねる。値が空のファイルは消す。
func treeWith(files map[string]string) map[string]string {
	tree := validTree()
	for k, v := range files {
		if v == "" {
			delete(tree, k)
			continue
		}
		tree[k] = v
	}
	return tree
}

func treeFiles() ([]string, error) { return []string{"x/a.go", "y.md"}, nil }

func runArgs(root string) []string {
	return []string{
		"-rulesets", filepath.Join(root, "rulesets"),
		"-checks", filepath.Join(root, "checks.json"),
		"-workflows", filepath.Join(root, "wf"),
	}
}

func sandboxArgs(t *testing.T, tree sandboxfixture.Tree) []string {
	t.Helper()
	root := sandboxfixture.Write(t, tree)
	return []string{
		"-rulesets", filepath.Join(root, sandboxfixture.RulesetsDir),
		"-checks", filepath.Join(root, sandboxfixture.ChecksFile),
		"-workflows", filepath.Join(root, sandboxfixture.WorkflowsDir),
	}
}

func Test_run(t *testing.T) {
	t.Parallel()

	// 木は lib/sandboxfixture が持つ。
	t.Run("sandbox の木", func(t *testing.T) {
		t.Parallel()

		t.Run("ruleset の sandbox への apply を報告する判定の job が形を満たす", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.NoError(t, run(sandboxArgs(t, sandboxfixture.New()), treeFiles, &out))
			assert.Contains(t, out.String(), "ruleset の required context 4 件、検査 1 件と workflow 7 件")
		})

		t.Run("go-modules の action が在るのに読めなければ、判定せずに読めないで落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New()
			tree[sandboxfixture.GoModulesAction] = "runs: [\n"
			require.ErrorIs(t, run(sandboxArgs(t, tree), treeFiles, &bytes.Buffer{}), gomodules.ErrUnreadable)
		})

		t.Run("go-modules の action の正本が環境を替える形を持てば、判定せずに落ちる", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, run(sandboxArgs(t, sandboxfixture.New().Replace(t, sandboxfixture.GoModulesAction, "        set -euo pipefail\n        # download", "        set -euo pipefail\n        echo X=1 >> \"$GITHUB_ENV\"\n        # download")), treeFiles, &bytes.Buffer{}), gomodules.ErrUnsafe)
		})

		t.Run("go-modules の action が無ければ、判定の job の download の step も run: として落ちる", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.ErrorIs(t, run(sandboxArgs(t, sandboxfixture.New().Without(t, sandboxfixture.GoModulesAction)), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "判定の step より前の step に run: を置けません")
		})

		t.Run("ruleset が sandbox への apply を required とするのに報告する job が無ければ落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New().Replace(t, sandboxfixture.SandboxWorkflow, "  sandbox-apply:\n", "  sandbox-judge:\n")
			var out bytes.Buffer
			require.ErrorIs(t, run(sandboxArgs(t, tree), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "required context `sandbox-apply` を報告する job は 1 件必要です（実際: 0）")
		})

		t.Run("判定の job が apply の job を1つ待たなければ落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New().Replace(t, sandboxfixture.SandboxWorkflow, "    needs: [apply-sandbox-identity, apply-sandbox-workload]\n", "    needs: [apply-sandbox-workload]\n")
			var out bytes.Buffer
			require.ErrorIs(t, run(sandboxArgs(t, tree), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "の needs: に `apply-sandbox-identity` がありません")
		})

		t.Run("sandbox の apply の workflow の pull_request に paths を置けば落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New().Replace(t, sandboxfixture.SandboxWorkflow, "    branches: # branch-set: deploy-env", "    paths:\n      - 'env/**'\n    branches: # branch-set: deploy-env")
			var out bytes.Buffer
			require.ErrorIs(t, run(sandboxArgs(t, tree), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "の pull_request に `paths` が残っています")
		})

		t.Run("sandbox の apply の workflow の types が edited を欠けば落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New().Replace(t, sandboxfixture.SandboxWorkflow, "types: [opened, synchronize, reopened, edited]", "types: [opened, synchronize, reopened]")
			var out bytes.Buffer
			require.ErrorIs(t, run(sandboxArgs(t, tree), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "terraform-apply-sandbox.yaml の pull_request の types は")
		})
	})

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("宣言と workflow が一致すれば件数を出して通る", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, validTree())
			var out bytes.Buffer
			require.NoError(t, run(runArgs(root), treeFiles, &out))
			assert.Contains(t, out.String(), "ruleset の required context 3 件、検査 2 件と workflow 5 件")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("違反は件数とともに、ファイルの順に並べて落ちる", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, treeWith(map[string]string{
				"wf/b.yaml": "on:\n  pull_request:\n  workflow_call:\njobs:\n  b:\n    runs-on: x\n",
				"wf/a.yaml": "on:\n  pull_request:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n",
			}))
			var out bytes.Buffer
			err := run(runArgs(root), treeFiles, &out)
			require.Error(t, err)
			assert.Contains(t, out.String(), "2 件の不整合")
			assert.Less(t, strings.Index(out.String(), "a.yaml"), strings.Index(out.String(), "b.yaml"))
		})

		legacy := `{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "a"}]}}]}`
		for name, c := range map[string]struct {
			files map[string]string
			want  string
		}{
			"呼ばれる workflow が pull_request で起動する": {
				map[string]string{"wf/a.yaml": "on:\n  pull_request:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n"},
				"pull_request で起動します",
			},
			"呼ばれる workflow の job が if: x を持つ": {
				map[string]string{"wf/a.yaml": "on:\n  workflow_call:\njobs:\n  a:\n    if: x\n    runs-on: x\n"},
				"job `a` の if: が always() ではありません",
			},
			"古い単一の ruleset の宣言が木に在っても、呼ばれる workflow が pull_request で起動する": {
				map[string]string{
					"branch-protection.json":                  legacy,
					".github/settings/branch-protection.json": legacy,
					"wf/a.yaml": "on:\n  pull_request:\n  workflow_call:\njobs:\n  a:\n    if: github.event_name == 'pull_request'\n    runs-on: x\n",
				},
				"pull_request で起動します",
			},
			"デプロイブランチの ruleset の context の workflow の types が edited を欠く": {
				map[string]string{"wf/deploy-gate.yaml": "on:\n  pull_request:\n    types: [opened, synchronize, reopened]\n    branches: # branch-set: deploy-env\n      - 'admin'\njobs:\n  deploy-source-check:\n    runs-on: x\n"},
				"（無いもの: edited）",
			},
		} {
			t.Run(name+"なら落ちる", func(t *testing.T) {
				t.Parallel()
				root := writeFixture(t, treeWith(c.files))
				var out bytes.Buffer
				require.ErrorIs(t, run(runArgs(root), treeFiles, &out), errViolations)
				assert.Contains(t, out.String(), c.want)
			})
		}

		t.Run("pr-gate.yaml が無ければ落ちる", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, treeWith(map[string]string{"wf/pr-gate.yaml": ""}))
			var out bytes.Buffer
			require.ErrorIs(t, run(runArgs(root), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "pr-gate.yaml がありません")
		})

		t.Run("線の ruleset の違反は、-rulesets のディレクトリの lines.json へ報告する", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, treeWith(map[string]string{
				"rulesets/lines.json": `{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "gate"}, {"context": "build"}]}}]}`,
				"wf/ci.yaml":          "on:\n  pull_request:\njobs:\n  build:\n    runs-on: x\n",
			}))
			var out bytes.Buffer
			require.ErrorIs(t, run(runArgs(root), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "1 件の不整合")
			assert.Contains(t, out.String(), "  "+filepath.Join(root, "rulesets", "lines.json")+"\n")
			assert.Contains(t, out.String(), "（実際: [gate, build]）")
		})

		t.Run("検査の paths の pattern が木のどのファイルにも当たらなければ落ちる", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, validTree())
			var out bytes.Buffer
			require.ErrorIs(t, run(runArgs(root), func() ([]string, error) { return []string{"y.md"}, nil }, &out), errViolations)
			assert.Contains(t, out.String(), "1 件の不整合")
			assert.Contains(t, out.String(), "検査 `b` の paths の `x/**` が、リポジトリの木のどのファイルにも当たりません")
		})

		t.Run("木のファイルの一覧を得られなければ落ちる", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, validTree())
			require.ErrorIs(t, run(runArgs(root), func() ([]string, error) { return nil, errListFixture }, &bytes.Buffer{}), errListFixture)
		})

		t.Run("解釈できない workflow は違反として報告する", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, treeWith(map[string]string{"wf/broken.yaml": "on: [\n"}))
			var out bytes.Buffer
			require.ErrorIs(t, run(runArgs(root), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "workflow を解釈できません")
		})
	})

	t.Run("退化した入力", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			files map[string]string
			want  error
		}{
			"rulesets/ が無ければ読めない":       {map[string]string{"rulesets/common.json": "", "rulesets/lines.json": "", "rulesets/deploy-admin.json": ""}, requiredchecks.ErrRead},
			"rulesets/ が空なら0件":          {map[string]string{"rulesets/lines.json": "", "rulesets/deploy-admin.json": "", "rulesets/README.md": "x", "rulesets/common.json": ""}, requiredchecks.ErrNone},
			"checks.json が無ければ読めない":     {map[string]string{"checks.json": ""}, checksdecl.ErrDecl},
			"checks.json を解釈できなければ読めない": {map[string]string{"checks.json": "nope"}, checksdecl.ErrDecl},
			"検査が0件なら0件":                 {map[string]string{"checks.json": `{"checks": []}`}, checksdecl.ErrNoChecks},
			"線の検証の検査が0件なら0件":            {map[string]string{"checks.json": `{"checks": [{"name": "b", "workflow": "b.yaml", "paths": [], "scope": "change", "required": true}]}`}, checksdecl.ErrNoChecks},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				root := writeFixture(t, treeWith(c.files))
				require.ErrorIs(t, run(runArgs(root), treeFiles, &bytes.Buffer{}), c.want)
			})
		}

		t.Run("木のファイルが0件なら0件", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, validTree())
			require.ErrorIs(t, run(runArgs(root), func() ([]string, error) { return nil, nil }, &bytes.Buffer{}), errNoFiles)
		})

		t.Run("呼ばれる workflow がすべて解釈できなければ、成功で返らない", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, treeWith(map[string]string{"wf/a.yaml": "on: [\n", "wf/b.yaml": "on: [\n"}))
			var out bytes.Buffer
			require.ErrorIs(t, run(runArgs(root), treeFiles, &out), errViolations)
			assert.Contains(t, out.String(), "2 件の不整合")
			assert.Contains(t, out.String(), "workflow を解釈できません")
		})

		t.Run("workflow のディレクトリが無ければ落ちる", func(t *testing.T) {
			t.Parallel()
			root := writeFixture(t, validTree())
			args := runArgs(root)
			args[len(args)-1] = filepath.Join(root, "missing")
			require.Error(t, run(args, treeFiles, &bytes.Buffer{}))
		})
	})
}

func Test_gitLsFiles(t *testing.T) {
	t.Parallel()

	t.Run("追跡されているファイルだけを root からの path で返す", func(t *testing.T) {
		t.Parallel()
		root := writeFixture(t, map[string]string{"a.txt": "a", "dir/b.txt": "b", "untracked.txt": "u"})
		for _, args := range [][]string{{"init", "-q"}, {"add", "a.txt", "dir/b.txt"}} {
			require.NoError(t, exec.CommandContext(t.Context(), "git", append([]string{"-C", root}, args...)...).Run())
		}
		got, err := gitLsFiles(root)
		require.NoError(t, err)
		assert.Equal(t, []string{"a.txt", "dir/b.txt"}, got)
	})

	t.Run("リポジトリでなければ番兵で返す", func(t *testing.T) {
		t.Parallel()
		_, err := gitLsFiles(t.TempDir())
		require.ErrorIs(t, err, errLsFiles)
	})
}

func Test_pathFindings(t *testing.T) {
	t.Parallel()

	check := func(name string, paths ...string) checksdecl.Check { return checksdecl.Check{Name: name, Paths: paths} }
	files := []string{"scripts/a/b.go", "mise.toml"}

	t.Run("どの pattern もどれかのファイルに当たり、paths が空の検査は見なければ違反0件", func(t *testing.T) {
		t.Parallel()
		decl := checksdecl.Decl{Checks: []checksdecl.Check{check("a", "scripts/**", "**/*.go", "mise.toml"), check("always")}}
		assert.Empty(t, pathFindings(decl, "checks.json", files))
		assert.Empty(t, pathFindings(checksdecl.Decl{Checks: []checksdecl.Check{check("always")}}, "checks.json", nil))
	})

	t.Run("当たらない pattern ごとに、検査と pattern を名指して宣言へ報告する", func(t *testing.T) {
		t.Parallel()
		decl := checksdecl.Decl{Checks: []checksdecl.Check{check("a", "mise.toml", "env/**"), check("b", "docs/*.md")}}
		got := pathFindings(decl, "checks.json", files)
		require.Len(t, got, 2)
		assert.Equal(t, "checks.json", got[0].File)
		assert.Contains(t, got[0].Message, "検査 `a` の paths の `env/**`")
		assert.Contains(t, got[1].Message, "検査 `b` の paths の `docs/*.md`")
	})
}

func Test_readWorkflows(t *testing.T) {
	t.Parallel()

	t.Run("yaml と yml を拾い、それ以外を落とす", func(t *testing.T) {
		t.Parallel()
		root := writeFixture(t, map[string]string{
			"wf/a.yaml": "x", "wf/b.yml": "y", "wf/README.md": "z",
		})
		got, err := readWorkflows(filepath.Join(root, "wf"))
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Contains(t, got[0].File, "a.yaml")
	})

	t.Run("サブディレクトリは対象にしない", func(t *testing.T) {
		t.Parallel()
		root := writeFixture(t, map[string]string{"wf/a.yaml": "x", "wf/sub/b.yaml": "y"})
		got, err := readWorkflows(filepath.Join(root, "wf"))
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})

	t.Run("ディレクトリが無ければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := readWorkflows(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
	})
}
