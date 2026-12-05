package sandboxfixture

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fatalTB は、Fatalf を記録して戻る testing.TB。失敗させる経路を、テスト自身を落とさずに確かめる。
type fatalTB struct {
	testing.TB
	fatal string
}

func (f *fatalTB) Helper() {}

func (f *fatalTB) Fatalf(format string, args ...any) { f.fatal = fmt.Sprintf(format, args...) }

func Test_New(t *testing.T) {
	t.Parallel()

	t.Run("3つの読み手が読む宣言・workflow・root を持つ", func(t *testing.T) {
		t.Parallel()
		tree := New()
		for _, p := range []string{BranchesFile, EnvironmentsFile, ChecksFile, SandboxWorkflow, AdminIdentityRoot, SandboxIdentityRoot, SandboxWorkloadRoot, RulesetsDir + "/deploy-admin.json"} {
			assert.Contains(t, tree, p)
		}
		assert.Contains(t, tree[BranchesFile], `"validation": { "env": "sandbox" }`)
		assert.Contains(t, tree[RulesetsDir+"/deploy-admin.json"], `"context": "sandbox-apply"`)
	})

	t.Run("写しを変えてもほかの写しは変わらない", func(t *testing.T) {
		t.Parallel()
		a := New()
		a[BranchesFile] = "changed"
		assert.NotEqual(t, "changed", New()[BranchesFile])
	})
}

func Test_Write(t *testing.T) {
	t.Parallel()

	t.Run("木の各ファイルを一時ディレクトリの下へ書く", func(t *testing.T) {
		t.Parallel()
		root := Write(t, Tree{"a/b/c.txt": "x", "d.txt": "y"})
		got, err := os.ReadFile(filepath.Join(root, "a", "b", "c.txt")) //nolint:gosec // t.TempDir の下
		require.NoError(t, err)
		assert.Equal(t, "x", string(got))
		got, err = os.ReadFile(filepath.Join(root, "d.txt")) //nolint:gosec // t.TempDir の下
		require.NoError(t, err)
		assert.Equal(t, "y", string(got))
	})

	t.Run("空の木は空のディレクトリになる", func(t *testing.T) {
		t.Parallel()
		entries, err := os.ReadDir(Write(t, Tree{}))
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("書けなければ失敗させる", func(t *testing.T) {
		t.Parallel()
		f := &fatalTB{TB: t}
		Write(f, Tree{"a": "x", "a/b": "y"})
		assert.NotEmpty(t, f.fatal)
	})
}

func TestTree_Replace(t *testing.T) {
	t.Parallel()

	t.Run("置き換え元をすべて置き換えた写しを返し、元の木は変えない", func(t *testing.T) {
		t.Parallel()
		tree := Tree{"a": "x-x", "b": "x"}
		got := tree.Replace(t, "a", "x", "y")
		assert.Equal(t, Tree{"a": "y-y", "b": "x"}, got)
		assert.Equal(t, "x-x", tree["a"])
	})

	t.Run("置き換え元が無ければ失敗させる", func(t *testing.T) {
		t.Parallel()
		f := &fatalTB{TB: t}
		Tree{"a": "x"}.Replace(f, "a", "z", "y")
		assert.Contains(t, f.fatal, "置き換え元")
	})

	t.Run("path が無ければ失敗させる", func(t *testing.T) {
		t.Parallel()
		f := &fatalTB{TB: t}
		Tree{"a": "x"}.Replace(f, "b", "x", "y")
		assert.Contains(t, f.fatal, "木に b がありません")
	})
}

func TestTree_Without(t *testing.T) {
	t.Parallel()

	t.Run("path を除いた写しを返し、元の木は変えない", func(t *testing.T) {
		t.Parallel()
		tree := Tree{"a": "x", "b": "y"}
		assert.Equal(t, Tree{"b": "y"}, tree.Without(t, "a"))
		assert.Contains(t, tree, "a")
	})

	t.Run("path が無ければ失敗させる", func(t *testing.T) {
		t.Parallel()
		f := &fatalTB{TB: t}
		Tree{"a": "x"}.Without(f, "b")
		assert.Contains(t, f.fatal, "木に b がありません")
	})
}

func TestDownload(t *testing.T) {
	t.Parallel()

	t.Run("fixture の action の正本は、出所の検査と判定の job の download の step に当たる", func(t *testing.T) {
		t.Parallel()
		d := Download(t)
		n := 0
		for _, j := range workflow.SplitJobs(New()[SandboxWorkflow]).Jobs {
			if j.ID == "sandbox-source-check" || j.ID == "sandbox-apply" {
				n++
				assert.NotEmpty(t, d.StepLines(j), "job %s", j.ID)
			}
		}
		assert.Equal(t, 2, n, "出所の検査と判定の job が fixture に在ること")
	})
}
