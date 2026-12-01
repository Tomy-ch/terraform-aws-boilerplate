package checksdecl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
)

func testBranches() branchdecl.Branches {
	return branchdecl.Branches{
		Deploy: []branchdecl.DeployBranch{
			{Branch: "admin", Env: "admin", From: []string{"release/"}},
			{Branch: "production", ReleaseBase: true},
		},
		Lines:       branchdecl.Lines{Release: "release/", Hotfix: "hotfix/"},
		LineVersion: branchdecl.VersionForm,
		Revert:      "revert/",
	}
}

func boolp(v bool) *bool { return &v }

func TestDecl_Select(t *testing.T) {
	t.Parallel()

	d := Decl{Checks: []Check{
		{Name: "always", Paths: []string{}, Scope: ScopeChange, Required: boolp(true)},
		{Name: "go", Paths: []string{"**/*.go"}, Scope: ScopeTree, Required: boolp(true)},
		{Name: "plan", Paths: []string{"env/**"}, Scope: ScopeTree, Required: boolp(true), PlanEnv: "admin", Contexts: []string{"plan-admin"}},
		{Name: "release", Paths: []string{}, Scope: ScopeTree, Required: boolp(false), Bases: []string{BaseDeploy}},
	}}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("変更が0件でも常に走る検査は走らせる", func(t *testing.T) {
			t.Parallel()
			got, err := d.Select(nil, "release/v0.2.0", testBranches())
			require.NoError(t, err)
			assert.Equal(t, []string{"always"}, got)
		})

		t.Run("当たる path の検査を宣言の順に加える", func(t *testing.T) {
			t.Parallel()
			got, err := d.Select([]string{"env/admin/main.tf", "scripts/a.go"}, "release/v0.2.0", testBranches())
			require.NoError(t, err)
			assert.Equal(t, []string{"always", "go", "plan"}, got)
		})

		t.Run("bases が deploy の検査はデプロイブランチ宛でだけ走らせる", func(t *testing.T) {
			t.Parallel()
			got, err := d.Select(nil, "production", testBranches())
			require.NoError(t, err)
			assert.Equal(t, []string{"always", "release"}, got)
		})

		t.Run("plan は env へ運ばない base では走らせない", func(t *testing.T) {
			t.Parallel()
			got, err := d.Select([]string{"env/admin/main.tf"}, "hotfix/v0.2.1", testBranches())
			require.NoError(t, err)
			assert.Equal(t, []string{"always"}, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("base が線でもデプロイブランチでもなければ誤りにする", func(t *testing.T) {
			t.Parallel()
			_, err := d.Select(nil, "feature/x", testBranches())
			require.ErrorIs(t, err, ErrBase)
		})

		t.Run("plan_env の env を持つデプロイブランチが無ければ誤りにする", func(t *testing.T) {
			t.Parallel()
			bad := Decl{Checks: []Check{{Name: "plan", Paths: []string{}, Scope: ScopeTree, Required: boolp(true), PlanEnv: "security", Contexts: []string{"plan-security"}}}}
			_, err := bad.Select(nil, "release/v0.2.0", testBranches())
			require.ErrorIs(t, err, ErrPlanEnv)
		})
	})
}

func Test_touches(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("どれかのファイルがどれかの path に当たれば真", func(t *testing.T) {
			t.Parallel()
			assert.True(t, touches([]string{"a/**", "b"}, []string{"x", "b"}))
			assert.False(t, touches([]string{"a/**"}, []string{"x"}))
			assert.False(t, touches([]string{"a/**"}, nil))
		})
	})
}

func Test_feedsEnv(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			base string
			want bool
		}{
			"from の線なら真":       {"release/v0.2.0", true},
			"接頭辞だけの名前は線でないので偽": {"release/", false},
			"from でない線なら偽":     {"hotfix/v0.2.1", false},
			"デプロイブランチなら偽":      {"admin", false},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := feedsEnv(testBranches(), "admin", c.base)
				require.NoError(t, err)
				assert.Equal(t, c.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("env を持つデプロイブランチが無ければ誤りにする", func(t *testing.T) {
			t.Parallel()
			_, err := feedsEnv(testBranches(), "dev", "release/v0.2.0")
			require.ErrorIs(t, err, ErrPlanEnv)
		})
	})
}

func TestBaseRole(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			base, want string
		}{
			"release の線は線": {"release/v0.2.0", BaseLine},
			"hotfix の線は線":  {"hotfix/v0.2.1", BaseLine},
			"env を持つデプロイブランチはデプロイブランチ":   {"admin", BaseDeploy},
			"env を持たないデプロイブランチもデプロイブランチ": {"production", BaseDeploy},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := BaseRole(testBranches(), c.base)
				require.NoError(t, err)
				assert.Equal(t, c.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, base := range map[string]string{
			"線でもデプロイブランチでもない名前": "feature/x",
			"線の接頭辞だけの名前":        "release/",
			"空の名前":              "",
		} {
			t.Run(name+"は誤りにする", func(t *testing.T) {
				t.Parallel()
				_, err := BaseRole(testBranches(), base)
				require.ErrorIs(t, err, ErrBase)
			})
		}
	})
}

func TestCheck_Selected(t *testing.T) {
	t.Parallel()

	plan := Check{Name: "plan", Paths: []string{"env/**"}, Scope: ScopeTree, Required: boolp(true), PlanEnv: "admin", Contexts: []string{"plan-admin"}}

	for name, c := range map[string]struct {
		files []string
		base  string
		want  bool
	}{
		"env へ運ぶ線で path に当たれば走る": {[]string{"env/admin/identity/main.tf"}, "release/v0.0.0", true},
		"path に当たらなければ走らない":      {[]string{"scripts/a.go"}, "release/v0.0.0", false},
		"env へ運ばない線では走らない":       {[]string{"env/admin/identity/main.tf"}, "hotfix/v0.0.1", false},
		"デプロイブランチ宛では plan は走らない": {[]string{"env/admin/identity/main.tf"}, "admin", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := plan.Selected(c.files, c.base, testBranches())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("base が線でもデプロイブランチでもなければ誤りにする", func(t *testing.T) {
		t.Parallel()
		_, err := plan.Selected(nil, "feature/x", testBranches())
		require.ErrorIs(t, err, ErrBase)
	})
}
