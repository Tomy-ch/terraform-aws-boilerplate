package main

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func boolPtr(v bool) *bool { return &v }

func deployBranches(names ...string) []branchdecl.DeployBranch {
	out := make([]branchdecl.DeployBranch, 0, len(names))
	for _, n := range names {
		out = append(out, branchdecl.DeployBranch{Branch: n})
	}
	return out
}

func Test_readEnvironments(t *testing.T) {
	t.Parallel()

	t.Run("宣言を読む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "x-plan", "deploy_from": "protected-and-pull-requests", "can_admins_bypass": false}]`)
		envs, err := readEnvironments(p)
		require.NoError(t, err)
		require.Len(t, envs, 1)
		assert.Equal(t, "x-plan", envs[0].Name)
	})

	t.Run("解釈できなければ失敗する", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "x", "deploy_from": "any", "can_admins_bypass": false, "wait_timer": 0}]`)
		_, err := readEnvironments(p)
		require.ErrorIs(t, err, errDeclaration)
	})

	t.Run("承認者の宣言を読む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[
			{"name": "x-ops-apply", "deploy_from": "deploy-branch", "can_admins_bypass": false, "reviewers": ["repository-owner"]},
			{"name": "x-ops-approve", "deploy_from": "deploy-branch", "can_admins_bypass": false, "reviewers": ["repository-owner"]}]`)
		envs, err := readEnvironments(p)
		require.NoError(t, err)
		require.Len(t, envs, 2)
		require.NotNil(t, envs[1].Reviewers)
		assert.Equal(t, []string{reviewerRepositoryOwner}, *envs[1].Reviewers)
	})

	t.Run("dev の apply は reviewers の省略を許し、明示した null を拒む", func(t *testing.T) {
		t.Parallel()
		omitted := writeFile(t, t.TempDir(), "e.json", `[{"name": "dev-ops-apply", "deploy_from": "deploy-branch", "can_admins_bypass": false}]`)
		envs, err := readEnvironments(omitted)
		require.NoError(t, err)
		require.Len(t, envs, 1)
		assert.Nil(t, envs[0].Reviewers)
		explicit := writeFile(t, t.TempDir(), "e.json", `[{"name": "dev-ops-apply", "deploy_from": "deploy-branch", "can_admins_bypass": false, "reviewers": null}]`)
		_, err = readEnvironments(explicit)
		require.ErrorIs(t, err, errDeclaration)
	})

	t.Run("承認者を持てないほかの environment の明示した null も拒む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "x", "deploy_from": "any", "can_admins_bypass": false, "reviewers": null}]`)
		_, err := readEnvironments(p)
		require.ErrorIs(t, err, errDeclaration)
	})

	t.Run("承認者を持てない environment の空の一覧も拒む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "x", "deploy_from": "any", "can_admins_bypass": false, "reviewers": []}]`)
		_, err := readEnvironments(p)
		require.ErrorIs(t, err, errDeclaration)
	})

	t.Run("規則に反すれば失敗する", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[]`)
		_, err := readEnvironments(p)
		require.ErrorIs(t, err, errEmptyDeclaration)
	})

	cases := []struct {
		name string
		body string
	}{
		// 後の false が前の true を黙って上書きすれば、管理者の迂回を許す宣言が通ってしまう。
		{"同じ要素の can_admins_bypass の重複は拒む", `[{"name": "x", "deploy_from": "any", "can_admins_bypass": true, "can_admins_bypass": false}]`},
		{"object なら拒む", `{}`},
		{"要素が null なら拒む", `[null]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := writeFile(t, t.TempDir(), "e.json", tc.body)
			_, err := readEnvironments(p)
			require.ErrorIs(t, err, errDeclaration)
		})
	}
}

func Test_readVulnerabilityReporting(t *testing.T) {
	t.Parallel()

	readCases := []struct {
		name string
		body string
		want bool
	}{
		{"true を読む", `{"enabled": true}`, true},
		{"false を読む", `{"enabled": false}`, false},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readVulnerabilityReporting(writeFile(t, t.TempDir(), "v.json", tc.body))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	rejectCases := []struct {
		name string
		body string
	}{
		{"enabled が無ければ拒む", `{}`},
		{"enabled が null なら拒む", `{"enabled": null}`},
		{"enabled が文字列なら拒む", `{"enabled": "true"}`},
		{"宣言に無いキーは拒む", `{"enabled": true, "visibility": "public"}`},
		{"字面の違うキーは拒む", `{"Enabled": true}`},
		// 後の値が前の値を黙って上書きすれば、どちらを宣言したのかが読めない。
		{"enabled の重複は拒む", `{"enabled": false, "enabled": true}`},
		{"値の後の余分な内容は拒む", `{"enabled": true} {}`},
		{"配列なら拒む", `[{"enabled": true}]`},
		{"空のファイルは拒む", ``},
		{"ファイル全体が null なら拒む", `null`},
		{"ファイル全体が真偽値なら拒む", `true`},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := readVulnerabilityReporting(writeFile(t, t.TempDir(), "v.json", tc.body))
			require.ErrorIs(t, err, errDeclaration)
		})
	}

	t.Run("ファイルが無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := readVulnerabilityReporting(filepath.Join(t.TempDir(), "missing.json"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

func Test_validateEnvironments(t *testing.T) {
	t.Parallel()

	env := func(name, from string, bypass *bool) environment {
		return environment{Name: name, DeployFrom: from, CanAdminsBypass: bypass}
	}
	off := boolPtr(false)
	owner := &[]string{reviewerRepositoryOwner}
	gated := func(name, from string) environment {
		return environment{Name: name, DeployFrom: from, CanAdminsBypass: off, Reviewers: owner}
	}
	cases := []struct {
		name    string
		in      []environment
		wantErr error
	}{
		{"plan / apply / apply-identity / unlock-identity / unlock / 任意の名前は通る", []environment{
			env("a-plan", deployFromProtectedPR, off),
			env("a-apply", deployFromDeployBranch, off),
			env("a-apply-identity", deployFromDeployBranch, off),
			env("a-unlock-identity", deployFromDeployBranch, off),
			env("a-unlock", deployFromDeployBranch, off),
			env("copilot", deployFromAny, off),
		}, nil},
		{"0件は拒む", nil, errEmptyDeclaration},
		{"名前が空なら拒む", []environment{env("", deployFromAny, off)}, errDeclaration},
		{"名前の重複は拒む", []environment{env("x", deployFromAny, off), env("x", deployFromAny, off)}, errDeclaration},
		{"未知の deploy_from は拒む", []environment{env("x", "all", off)}, errDeclaration},
		{"can_admins_bypass の省略は拒む", []environment{env("x", deployFromAny, nil)}, errDeclaration},
		{"管理者の迂回を許す宣言は拒む", []environment{env("x", deployFromAny, boolPtr(true))}, errDeclaration},
		{"apply が Pull Request を許す宣言は拒む", []environment{env("a-apply", deployFromProtectedPR, off)}, errDeclaration},
		{"apply-identity が任意のブランチを許す宣言は拒む", []environment{env("a-apply-identity", deployFromAny, off)}, errDeclaration},
		{"unlock-identity が Pull Request を許す宣言は拒む", []environment{env("a-unlock-identity", deployFromProtectedPR, off)}, errDeclaration},
		{"plan が Pull Request を許さない宣言は拒む", []environment{env("a-plan", deployFromProtected, off)}, errDeclaration},
		{"apply が保護ブランチ全体を許す宣言は拒む", []environment{env("a-apply", deployFromProtected, off)}, errDeclaration},
		{"unlock-identity が保護ブランチ全体を許す宣言は拒む", []environment{env("a-unlock-identity", deployFromProtected, off)}, errDeclaration},
		{"unlock が Pull Request を許す宣言は拒む", []environment{env("a-unlock", deployFromProtectedPR, off)}, errDeclaration},
		{"unlock が保護ブランチ全体を許す宣言は拒む", []environment{env("a-unlock", deployFromProtected, off)}, errDeclaration},
		{"plan がデプロイブランチだけを許す宣言は拒む", []environment{env("a-plan", deployFromDeployBranch, off)}, errDeclaration},
		{"deployment-identity の名前でない environment は deploy-branch を使えない", []environment{env("copilot", deployFromDeployBranch, off)}, errDeclaration},
		{"ops-migrate の role と承認の environment はデプロイブランチを許して通る", []environment{
			env("a-ops-plan", deployFromDeployBranch, off),
			gated("a-ops-apply", deployFromDeployBranch),
			gated("a-ops-approve", deployFromDeployBranch),
			env("a-ops-verify", deployFromDeployBranch, off),
		}, nil},
		{"ops-migrate の plan が Pull Request を許す宣言は拒む", []environment{env("a-ops-plan", deployFromProtectedPR, off)}, errDeclaration},
		{"承認の environment が保護ブランチ全体を許す宣言は拒む", []environment{gated("a-ops-apply", deployFromDeployBranch), gated("a-ops-approve", deployFromProtected)}, errDeclaration},
		{"ops-migrate の apply が承認者を持たない宣言は拒む", []environment{env("a-ops-apply", deployFromDeployBranch, off), gated("a-ops-approve", deployFromDeployBranch)}, errDeclaration},
		{"承認の environment が承認者を持たない宣言は拒む", []environment{gated("a-ops-apply", deployFromDeployBranch), env("a-ops-approve", deployFromDeployBranch, off)}, errDeclaration},
		{"ops-migrate の apply に対の承認の environment が無ければ拒む", []environment{gated("a-ops-apply", deployFromDeployBranch)}, errDeclaration},
		{"承認の environment に対の apply が無ければ拒む", []environment{gated("a-ops-approve", deployFromDeployBranch)}, errDeclaration},
		{"ほかの environment が承認者を持つ宣言は拒む", []environment{gated("a-ops-plan", deployFromDeployBranch)}, errDeclaration},
		{"deployment-identity の名前でない environment が承認者を持つ宣言は拒む", []environment{gated("copilot", deployFromAny)}, errDeclaration},
		{"merge を承認とする env は、承認者の無い apply と承認の environment の無い組で通る", []environment{
			env("dev-ops-plan", deployFromDeployBranch, off),
			env("dev-ops-apply", deployFromDeployBranch, off),
			env("dev-ops-verify", deployFromDeployBranch, off),
		}, nil},
		{"merge を承認とする env の apply が承認者を持つ宣言は拒む", []environment{gated("dev-ops-apply", deployFromDeployBranch)}, errDeclaration},
		{"merge を承認とする env の承認の environment は拒む", []environment{env("dev-ops-apply", deployFromDeployBranch, off), gated("dev-ops-approve", deployFromDeployBranch)}, errDeclaration},
		{"承認者を持つ env は、dev の形（承認者の無い apply だけ）を拒む", []environment{env("stg-ops-apply", deployFromDeployBranch, off)}, errDeclaration},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateEnvironments(tc.in)
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func Test_requiredDeployFrom(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		want   string
		wantOK bool
	}{
		{"admin-apply", deployFromDeployBranch, true},
		{"admin-apply-identity", deployFromDeployBranch, true},
		{"admin-unlock-identity", deployFromDeployBranch, true},
		{"admin-plan", deployFromProtectedPR, true},
		{"admin-unlock", deployFromDeployBranch, true},
		{"admin-unlocker", "", false},
		{"copilot", "", false},
		{"admin-planner", "", false},
		{"admin-ops-plan", deployFromDeployBranch, true},
		{"admin-ops-apply", deployFromDeployBranch, true},
		{"admin-ops-verify", deployFromDeployBranch, true},
		{"admin-ops-unlock", "", false},
		{"admin-ops-approve", deployFromDeployBranch, true},
		{"ops-approve", "", false},
		{"admin-approve", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := requiredDeployFrom(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_deployNamesByEnv(t *testing.T) {
	t.Parallel()

	b := branches{Deploy: []branchdecl.DeployBranch{
		{Branch: "admin", Env: "admin"}, {Branch: "production"}, {Branch: "security", Env: "security"}, {Branch: "develop"},
	}}

	t.Run("env を持つデプロイブランチを宣言の順に返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"admin", "security"}, deployNamesByEnv(b, true))
	})

	t.Run("env を持たないデプロイブランチを宣言の順に返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"production", "develop"}, deployNamesByEnv(b, false))
	})

	t.Run("当たるものが無ければ空を返す", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, deployNamesByEnv(branches{Deploy: []branchdecl.DeployBranch{{Branch: "production"}}}, true))
	})
}

func Test_rulesetIncludes(t *testing.T) {
	t.Parallel()

	got := rulesetIncludes(branches{Deploy: deployBranches("production", "develop"), Lines: branchdecl.Lines{Release: "release/", Hotfix: "hotfix/"}, Revert: "revert/"})
	assert.Equal(t, []string{
		"refs/heads/production",
		"refs/heads/develop",
		"refs/heads/release/**/*",
		"refs/heads/hotfix/**/*",
	}, got)
}

// `**` は `/` を跨ぐ。
func rulesetProtects(includes []string, ref string) bool {
	for _, inc := range includes {
		if prefix, ok := strings.CutSuffix(inc, "**/*"); ok {
			if strings.HasPrefix(ref, prefix) && len(ref) > len(prefix) {
				return true
			}
			continue
		}
		if inc == ref {
			return true
		}
	}
	return false
}

func Test_environmentPatterns(t *testing.T) {
	t.Parallel()

	b := branches{
		Deploy: []branchdecl.DeployBranch{{Branch: "admin", Env: "admin", From: []string{"release/"}}, {Branch: "production"}, {Branch: "develop"}},
		Lines:  branchdecl.Lines{Release: "release/"},
		Revert: "revert/",
	}
	env := func(name, from string) environment { return environment{Name: name, DeployFrom: from} }

	t.Run("protected は固定名と1階層の接頭辞に展開する", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"admin", "production", "develop", "release/*"}, environmentPatterns(b, env("x", deployFromProtected)))
	})

	t.Run("protected-and-pull-requests は Pull Request の ref を足す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"admin", "production", "develop", "release/*", pullRequestRef}, environmentPatterns(b, env("admin-plan", deployFromProtectedPR)))
	})

	t.Run("any は policy を持たない", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, environmentPatterns(b, env("copilot", deployFromAny)))
	})

	t.Run("deploy-branch は名前の env のデプロイブランチだけに展開する", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock"} {
			assert.Equal(t, []string{"admin"}, environmentPatterns(b, env(name, deployFromDeployBranch)), name)
		}
	})

	t.Run("承認の environment の deploy-branch は対の env のデプロイブランチだけに展開する", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"admin"}, environmentPatterns(b, env("admin-ops-approve", deployFromDeployBranch)))
	})

	t.Run("deploy-branch は env のデプロイブランチが無ければ何も許さない", func(t *testing.T) {
		t.Parallel()
		got := environmentPatterns(b, env("prd-apply", deployFromDeployBranch))
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("environment が許すブランチは ruleset も保護する", func(t *testing.T) {
		t.Parallel()
		// environment のパターンの `*` は `/` に当たらない（path.Match と同じ意味）。
		patterns := environmentPatterns(b, env("x", deployFromProtected))
		includes := rulesetIncludes(b)
		for _, branch := range []string{"production", "develop", "release/v0.1.0", "release/a/b", "feature/x", "staging"} {
			allowed := false
			for _, p := range patterns {
				ok, err := path.Match(p, branch)
				require.NoError(t, err)
				allowed = allowed || ok
			}
			if allowed {
				assert.True(t, rulesetProtects(includes, "refs/heads/"+branch), branch)
			}
		}
	})
}

func Test_validatePromotionOrder(t *testing.T) {
	t.Parallel()

	rel := []string{"release/"}
	full := func(after []string) branchdecl.Branches {
		return branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "admin", Env: "admin", From: rel},
			{Branch: "production", Env: "prd", From: rel, ReleaseBase: true, After: after},
			{Branch: "staging", Env: "stg", From: rel},
			{Branch: "develop", Env: "dev", From: rel},
		}}
	}
	cases := map[string]struct {
		b       branchdecl.Branches
		wantErr bool
	}{
		"after が develop と staging にちょうど一致すれば通る": {full([]string{"staging", "develop"}), false},
		"after が無ければ拒む":                          {full(nil), true},
		"staging を外した after は拒む":                 {full([]string{"develop"}), true},
		"admin へ差し替えた after は拒む":                 {full([]string{"develop", "admin"}), true},
		"余分な先行を足した after は拒む":                    {full([]string{"develop", "staging", "admin"}), true},
		"先行は env から引く（ブランチの名前に依らない）": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "prod", Env: "prd", From: rel, ReleaseBase: true, After: []string{"qa", "dv"}},
			{Branch: "qa", Env: "stg", From: rel},
			{Branch: "dv", Env: "dev", From: rel},
		}}, false},
		"prd のデプロイブランチが無ければ見ない": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "production", ReleaseBase: true},
		}}, false},
		"prd が在り先行の env が欠ければ、after が無くても拒む": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "production", Env: "prd", From: rel, ReleaseBase: true},
			{Branch: "develop", Env: "dev", From: rel},
		}}, true},
		"release_base を env の無いブランチへ移し、prd の after を消しても拒む": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "main", ReleaseBase: true},
			{Branch: "production", Env: "prd", From: rel},
			{Branch: "staging", Env: "stg", From: rel},
			{Branch: "develop", Env: "dev", From: rel},
		}}, true},
		"prd のデプロイブランチが無い宣言で after を持てば拒む": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "main", ReleaseBase: true, After: []string{"develop"}},
			{Branch: "develop", Env: "dev", From: rel},
		}}, true},
		"prd のデプロイブランチが無く after も無い宣言は通す": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "main", ReleaseBase: true},
			{Branch: "develop", Env: "dev", From: rel},
		}}, false},
		"先行の env が揃わない構成で after を持てば拒む": {branchdecl.Branches{Deploy: []branchdecl.DeployBranch{
			{Branch: "production", Env: "prd", From: rel, ReleaseBase: true, After: []string{"develop"}},
			{Branch: "develop", Env: "dev", From: rel},
		}}, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := validatePromotionOrder(tc.b)
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, branchdecl.ErrDeclaration)
		})
	}
}

func Test_opsApplyRole(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "ops-apply", opsApplyRole())
}

func Test_approvePair(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		want   string
		wantOK bool
	}{
		{"admin-ops-approve", "admin-ops-apply", true},
		{"log-archive-ops-approve", "log-archive-ops-apply", true},
		{"dev-ops-approve", "dev-ops-apply", true},
		{"ops-approve", "", false},
		{"-ops-approve", "", false},
		{"admin-ops-ops-approve", "", false},
		{"admin-ops-apply", "", false},
		{"admin-approve", "", false},
		{"copilot", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := approvePair(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_requiresReviewers(t *testing.T) {
	t.Parallel()

	want := map[string]bool{
		"admin-ops-apply": true, "admin-ops-approve": true, "dev-ops-apply": false, "dev-ops-approve": true, "stg-ops-apply": true,
		"admin-ops-plan": false, "admin-ops-verify": false, "admin-apply": false, "admin-apply-identity": false,
		"ops-approve": false, "ops-apply": false, "copilot": false,
	}
	for name, w := range want {
		assert.Equal(t, w, requiresReviewers(name), name)
	}
}

func Test_mergeApprovedEnv(t *testing.T) {
	t.Parallel()

	for desc, tc := range map[string]struct {
		name   string
		want   string
		wantOK bool
	}{
		"dev の apply は dev":        {"dev-ops-apply", "dev", true},
		"dev の承認は dev":             {"dev-ops-approve", "dev", true},
		"dev の plan は対象外":          {"dev-ops-plan", "", false},
		"dev の ops でない apply は対象外": {"dev-apply", "", false},
		"stg の apply は対象外":         {"stg-ops-apply", "", false},
		"stg の承認は対象外":              {"stg-ops-approve", "", false},
		"env の無い名前は対象外":            {"ops-apply", "", false},
	} {
		t.Run(desc, func(t *testing.T) {
			t.Parallel()
			got, ok := mergeApprovedEnv(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_envBase(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		want   string
		wantOK bool
	}{
		{"admin-apply", "admin", true},
		{"admin-ops-apply", "admin", true},
		{"admin-ops-approve", "admin", true},
		{"log-archive-ops-approve", "log-archive", true},
		{"ops-approve", "", false},
		{"copilot", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := envBase(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_validateReviewers(t *testing.T) {
	t.Parallel()

	list := func(v ...string) *[]string { return &v }
	cases := []struct {
		name      string
		env       string
		reviewers *[]string
		wantErr   bool
	}{
		{"apply がリポジトリの所有者を持てば通る", "a-ops-apply", list(reviewerRepositoryOwner), false},
		{"承認の environment がリポジトリの所有者を持てば通る", "a-ops-approve", list(reviewerRepositoryOwner), false},
		{"承認者を持たない environment は省略で通る", "a-ops-plan", nil, false},
		{"apply の省略は拒む", "a-ops-apply", nil, true},
		{"承認の environment の空の一覧は拒む", "a-ops-approve", list(), true},
		{"記号でない値は拒む", "a-ops-apply", list("octocat"), true},
		{"記号の重複は拒む", "a-ops-apply", list(reviewerRepositoryOwner, reviewerRepositoryOwner), true},
		{"記号とほかの値の組は拒む", "a-ops-apply", list(reviewerRepositoryOwner, "team"), true},
		{"ほかの environment の記号は拒む", "a-apply", list(reviewerRepositoryOwner), true},
		{"ほかの environment の空の一覧は拒む", "copilot", list(), true},
		{"merge を承認とする env の apply は省略で通る", "dev-ops-apply", nil, false},
		{"merge を承認とする env の apply の記号は拒む", "dev-ops-apply", list(reviewerRepositoryOwner), true},
		{"merge を承認とする env の apply の空の一覧は拒む", "dev-ops-apply", list(), true},
		{"merge を承認とする env の承認の environment は承認者があっても拒む", "dev-ops-approve", list(reviewerRepositoryOwner), true},
		{"merge を承認とする env の承認の environment は承認者が無くても拒む", "dev-ops-approve", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateReviewers(environment{Name: tc.env, Reviewers: tc.reviewers})
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errDeclaration)
		})
	}
}

func Test_checkApprovePairs(t *testing.T) {
	t.Parallel()

	names := func(v ...string) []environment {
		out := make([]environment, 0, len(v))
		for _, n := range v {
			out = append(out, environment{Name: n})
		}
		return out
	}
	t.Run("対が揃えば通る", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkApprovePairs(names("a-ops-apply", "a-ops-approve", "a-ops-plan", "copilot")))
	})
	t.Run("ops-migrate の environment が無ければ何も求めない", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkApprovePairs(names("a-apply", "copilot")))
	})
	t.Run("apply だけなら拒み、欠けた名前を出す", func(t *testing.T) {
		t.Parallel()
		err := checkApprovePairs(names("a-ops-apply", "b-ops-apply", "b-ops-approve"))
		require.ErrorIs(t, err, errDeclaration)
		assert.ErrorContains(t, err, "a-ops-approve")
	})
	t.Run("merge を承認とする env の apply には、承認の environment を求めない", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkApprovePairs(names("dev-ops-apply", "stg-ops-apply", "stg-ops-approve")))
	})
	t.Run("dev の apply と並ぶ、承認者を持つ stg の apply に承認の environment が無ければ、stg-ops-approve だけを名指して拒む", func(t *testing.T) {
		t.Parallel()
		owner := []string{reviewerRepositoryOwner}
		envs := []environment{{Name: "dev-ops-apply"}, {Name: "stg-ops-apply", Reviewers: &owner}}
		err := checkApprovePairs(envs)
		require.ErrorIs(t, err, errDeclaration)
		assert.ErrorContains(t, err, "stg-ops-approve")
		assert.NotContains(t, err.Error(), "dev-ops-approve")
	})
	t.Run("承認の environment だけなら拒み、欠けた名前を出す", func(t *testing.T) {
		t.Parallel()
		err := checkApprovePairs(names("a-ops-approve"))
		require.ErrorIs(t, err, errDeclaration)
		assert.ErrorContains(t, err, "a-ops-apply")
	})
}

func Test_rejectNullReviewers(t *testing.T) {
	t.Parallel()

	t.Run("reviewers の省略と一覧は通る", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "a"}, {"name": "b", "reviewers": ["repository-owner"]}, {"name": "c", "reviewers": []}]`)
		require.NoError(t, rejectNullReviewers(p))
	})

	t.Run("どれかの environment の reviewers が null なら、何件目かを出して errDeclaration", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `[{"name": "a"}, {"name": "b", "reviewers": null}]`)
		err := rejectNullReviewers(p)
		require.ErrorIs(t, err, errDeclaration)
		assert.ErrorContains(t, err, "2 件目")
	})

	t.Run("配列でなければ errDeclaration", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "e.json", `{}`)
		require.ErrorIs(t, rejectNullReviewers(p), errDeclaration)
	})

	t.Run("読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, rejectNullReviewers(filepath.Join(t.TempDir(), "none.json")), os.ErrNotExist)
	})
}
