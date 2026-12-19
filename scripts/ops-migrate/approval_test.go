package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/ghactions"
)

func testAPI(t *testing.T, w *world) ghactions.API {
	t.Helper()

	api, err := githubAPI(w.deps(), testRepo)
	require.NoError(t, err)

	return api
}

func Test_runApprover(t *testing.T) {
	t.Parallel()

	const path = "/repos/o/r/actions/runs/7/approvals"
	for name, c := range map[string]struct {
		body string
		want string
	}{
		"environment の承認者":        {`[{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"owner"}}]`, "owner"},
		"2人の承認者は、重ねずに名前の順につなぐ":    {`[{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"b"}},{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"a"}},{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"b"}}]`, "a,b"},
		"ほかの environment の拒否は見ない": {`[{"state":"rejected","environments":[{"name":"prd-ops-apply"}],"user":{"login":"x"}},{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"owner"}}]`, "owner"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.github[path] = c.body
			got, err := runApprover(testAPI(t, w), "7", "stg-ops-apply")
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, body := range map[string]string{
		"承認が無い":                 `[]`,
		"ほかの environment の承認だけ": `[{"state":"approved","environments":[{"name":"stg-ops-approve"}],"user":{"login":"owner"}}]`,
		"拒否が在る":                 `[{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"a"}},{"state":"rejected","environments":[{"name":"stg-ops-apply"}],"user":{"login":"b"}}]`,
		"承認者が無い":                `[{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{}}]`,
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.github[path] = body
			_, err := runApprover(testAPI(t, w), "7", "stg-ops-apply")
			require.ErrorIs(t, err, errNotApproved)
		})
	}

	t.Run("読めなければ errGitHub", func(t *testing.T) {
		t.Parallel()

		_, err := runApprover(testAPI(t, newWorld(t)), "8", "stg-ops-apply")
		require.ErrorIs(t, err, errGitHub)
	})

	t.Run("数字でない run の ID は、読まずに errUsage", func(t *testing.T) {
		t.Parallel()

		_, err := runApprover(testAPI(t, newWorld(t)), "../x", "stg-ops-apply")
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_readRun(t *testing.T) {
	t.Parallel()

	t.Run("同じ repository の run を読む", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.setRun("7", "ops-apply abc", "in_progress", "")
		got, err := readRun(testAPI(t, w), "7", testRepo)
		require.NoError(t, err)
		assert.Equal(t, "ops-apply abc", got.DisplayTitle)
		assert.Equal(t, "in_progress", got.Status)
	})

	t.Run("ほかの repository の run は errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.setRun("7", "t", "completed", "success")
		_, err := readRun(testAPI(t, w), "7", "o/other")
		require.ErrorIs(t, err, errNotApproved)
	})

	t.Run("読めなければ errGitHub", func(t *testing.T) {
		t.Parallel()

		_, err := readRun(testAPI(t, newWorld(t)), "7", testRepo)
		require.ErrorIs(t, err, errGitHub)
	})

	t.Run("数字でない run の ID は errUsage", func(t *testing.T) {
		t.Parallel()

		_, err := readRun(testAPI(t, newWorld(t)), "x", testRepo)
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_opsWorkflowPath(t *testing.T) {
	t.Parallel()

	t.Run("env の ops-migrate の workflow の path を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, ".github/workflows/ops-migrate-log-archive.yaml", opsWorkflowPath("log-archive"))
	})
}

func Test_fromOpsWorkflow(t *testing.T) {
	t.Parallel()

	ok := ghRun{Event: "workflow_dispatch", RunAttempt: 1, Path: opsWorkflowPath("stg")}
	t.Run("env の workflow の最初の attempt の workflow_dispatch の run なら真", func(t *testing.T) {
		t.Parallel()

		assert.True(t, fromOpsWorkflow(ok, "stg"))
	})

	for name, mutate := range map[string]func(*ghRun){
		"event が push":       func(r *ghRun) { r.Event = "push" },
		"run_attempt が 2":    func(r *ghRun) { r.RunAttempt = 2 },
		"run_attempt が無い":    func(r *ghRun) { r.RunAttempt = 0 },
		"ほかの env の workflow": func(r *ghRun) { r.Path = ".github/workflows/ops-migrate-prd.yaml" },
		"path が無い":           func(r *ghRun) { r.Path = "" },
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			r := ok
			mutate(&r)
			assert.False(t, fromOpsWorkflow(r, "stg"))
		})
	}
}

func Test_titleMatches(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		title string
		lines []string
		want  bool
	}{
		"apply の題にちょうど当たる":                  {"ops-apply stg e-1 d v1", nil, true},
		"approve の行の digest の集合が同じ（順は問わない）": {"ops-approve stg e-1 d v1 l2 l1", []string{"l1", "l2"}, true},
		"digest と版 ID を2組持つ題":               {"ops-apply stg e-1 d v1 d2 v2", nil, false},
		"版 ID が違う":                          {"ops-apply stg e-1 d v2", nil, false},
		"実行 ID が違う":                         {"ops-apply stg e-2 d v1", nil, false},
		"env が違う":                           {"ops-apply prd e-1 d v1", nil, false},
		"種類が違う":                             {"ops-approve stg e-1 d v1", nil, false},
		"行の digest が足りない":                   {"ops-approve stg e-1 d v1 l1", []string{"l1", "l2"}, false},
		"余分な行の digest":                      {"ops-approve stg e-1 d v1 l1 l2 l3", []string{"l1", "l2"}, false},
		"重複した行の digest":                     {"ops-approve stg e-1 d v1 l1 l1", []string{"l1", "l1"}, false},
		"区切りが空白1つでない":                       {"ops-apply  stg e-1 d v1", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			kind := strings.Fields(c.title)[0]
			if name == "種類が違う" {
				kind = "ops-apply"
			}
			assert.Equal(t, c.want, titleMatches(c.title, kind, "stg", "e-1", "d", "v1", c.lines))
		})
	}
}

func Test_buildApproval(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*world, manifest, string, string) {
		t.Helper()
		w := newWorld(t)
		d, v := w.plan(t)

		return w, w.manifest(t), d, v
	}
	build := func(t *testing.T, w *world, m manifest, d, v, approve string) (approvalRecord, error) {
		t.Helper()

		return buildApproval(testAPI(t, w), m, d, v, "stg", testRepo, applyRun, approve, oidcClaims{}, "")
	}

	t.Run("apply の承認と、approve の行の再確認を、manifest と行の digest に結び付けて組む", func(t *testing.T) {
		t.Parallel()

		w, m, d, v := setup(t)
		got, err := build(t, w, m, d, v, approveRun)
		require.NoError(t, err)
		ld, err := lineDigest(m.Lines[1])
		require.NoError(t, err)
		assert.Equal(t, approvalRecord{
			ManifestDigest: d, VersionID: v, Environment: "stg-ops-apply", Basis: basisEnvironment, RunID: applyRun, Approver: "owner",
			Reconfirmations: []reconfirmation{{Line: 2, LineDigest: ld, RunID: approveRun, Approver: "owner"}},
		}, got)
	})

	for env, branch := range map[string]string{"stg": "staging", "prd": "production"} {
		claims := oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: env + "-ops-apply", Ref: "refs/heads/" + branch, SHA: testRunSHA, Actor: testActor}

		t.Run(env+"は、デプロイブランチの claim が揃い、allow の行だけで再確認の run が無くても、environment の承認を読んで記録する", func(t *testing.T) {
			t.Parallel()

			w := newWorldIn(t, env)
			d, v := w.plan(t)
			m := w.manifest(t)
			m.Lines = m.Lines[:1]
			got, err := buildApproval(testAPI(t, w), m, d, v, env, testRepo, applyRun, "", claims, "refs/heads/"+branch)
			require.NoError(t, err)
			assert.Equal(t, approvalRecord{
				ManifestDigest: d, VersionID: v, Environment: env + "-ops-apply", Basis: basisEnvironment, RunID: applyRun, Approver: "owner",
				Reconfirmations: []reconfirmation{},
			}, got)
			assert.Contains(t, w.githubPaths(), "/repos/o/r/actions/runs/"+applyRun+"/approvals")
		})

		t.Run(env+"は、デプロイブランチの claim が揃い、allow の行だけでも、environment の承認が無ければ errNotApproved", func(t *testing.T) {
			t.Parallel()

			w := newWorldIn(t, env)
			d, v := w.plan(t)
			m := w.manifest(t)
			m.Lines = m.Lines[:1]
			w.github["/repos/o/r/actions/runs/"+applyRun+"/approvals"] = `[]`
			_, err := buildApproval(testAPI(t, w), m, d, v, env, testRepo, applyRun, "", claims, "refs/heads/"+branch)
			require.ErrorIs(t, err, errNotApproved)
			assert.Contains(t, w.githubPaths(), "/repos/o/r/actions/runs/"+applyRun+"/approvals")
		})
	}

	t.Run("approve の行が無ければ再確認の run を読まない", func(t *testing.T) {
		t.Parallel()

		w, m, d, v := setup(t)
		m.Lines = m.Lines[:1]
		got, err := build(t, w, m, d, v, "")
		require.NoError(t, err)
		assert.Empty(t, got.Reconfirmations)
	})

	for name, c := range map[string]struct {
		mutate  func(*testing.T, *world, manifest, string, string)
		approve string
	}{
		"apply の run の題が版 ID を持たない": {func(_ *testing.T, w *world, _ manifest, d, _ string) {
			w.setRun(applyRun, "ops-apply "+d, "in_progress", "")
		}, approveRun},
		"apply の run の題が digest を持たない": {func(_ *testing.T, w *world, _ manifest, _, v string) {
			w.setRun(applyRun, "ops-apply "+v, "in_progress", "")
		}, approveRun},
		"apply の run の題が正しく、status だけが実行中でない": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			apply, _ := w.titles(t)
			w.setRun(applyRun, apply, "completed", "cancelled")
		}, approveRun},
		"apply の承認が無い": {func(_ *testing.T, w *world, _ manifest, _, _ string) {
			w.github["/repos/o/r/actions/runs/"+applyRun+"/approvals"] = `[]`
		}, approveRun},
		"apply の run の event が workflow_dispatch でない": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.setRunField(t, applyRun, "event", "push")
		}, approveRun},
		"apply の run の workflow が env の ops-migrate の workflow でない": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.setRunField(t, applyRun, "path", ".github/workflows/ops-migrate-prd.yaml")
		}, approveRun},
		"再確認の run の event が workflow_dispatch でない": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.setRunField(t, approveRun, "event", "push")
		}, approveRun},
		"再確認の run が再実行の attempt": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.setRunField(t, approveRun, "run_attempt", 2)
		}, approveRun},
		"再確認の run の workflow が apply と別": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.setRunField(t, approveRun, "path", ".github/workflows/admin-recovery-approve.yaml")
		}, approveRun},
		"apply の run の応答に event が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, applyRun, "event")
		}, approveRun},
		"apply の run の応答に run_attempt が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, applyRun, "run_attempt")
		}, approveRun},
		"apply の run の応答に path が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, applyRun, "path")
		}, approveRun},
		"再確認 の run の応答に event が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, approveRun, "event")
		}, approveRun},
		"再確認 の run の応答に run_attempt が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, approveRun, "run_attempt")
		}, approveRun},
		"再確認 の run の応答に path が無い": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			w.dropRunField(t, approveRun, "path")
		}, approveRun},
		"再確認の run が無い":           {func(*testing.T, *world, manifest, string, string) {}, ""},
		"再確認の run が apply の run": {func(*testing.T, *world, manifest, string, string) {}, applyRun},
		"再確認の run の承認が無い": {func(_ *testing.T, w *world, _ manifest, _, _ string) {
			w.github["/repos/o/r/actions/runs/"+approveRun+"/approvals"] = `[]`
		}, approveRun},
		"再確認の run の題の行の digest だけが違う": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			_, approve := w.titles(t)
			words := strings.Fields(approve)
			words[len(words)-1] = strings.Repeat("0", 64)
			w.setRun(approveRun, strings.Join(words, " "), "completed", "success")
		}, approveRun},
		"再確認の run の題の manifest の digest だけが違う（別の manifest の再確認）": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			_, approve := w.titles(t)
			words := strings.Fields(approve)
			words[3] = strings.Repeat("0", 64)
			w.setRun(approveRun, strings.Join(words, " "), "completed", "success")
		}, approveRun},
		"再確認の run の題が正しく、status だけが終わっていない": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			_, approve := w.titles(t)
			w.setRun(approveRun, approve, "in_progress", "success")
		}, approveRun},
		"再確認の run の題が正しく、conclusion だけが失敗": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			_, approve := w.titles(t)
			w.setRun(approveRun, approve, "completed", "failure")
		}, approveRun},
		"再確認の run の題が正しく、repository だけがほかの run": {func(t *testing.T, w *world, _ manifest, _, _ string) {
			_, approve := w.titles(t)
			body, _ := json.Marshal(map[string]any{"display_title": approve, "status": "completed", "conclusion": "success", "repository": map[string]any{"full_name": "o/x"}})
			w.github["/repos/o/r/actions/runs/"+approveRun] = string(body)
		}, approveRun},
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			w, m, d, v := setup(t)
			c.mutate(t, w, m, d, v)
			_, err := build(t, w, m, d, v, c.approve)
			require.ErrorIs(t, err, errNotApproved)
		})
	}

	t.Run("再確認の run を読めなければ errGitHub", func(t *testing.T) {
		t.Parallel()

		w, m, d, v := setup(t)
		delete(w.github, "/repos/o/r/actions/runs/"+approveRun)
		_, err := build(t, w, m, d, v, approveRun)
		require.ErrorIs(t, err, errGitHub)
	})

	devSetup := func(t *testing.T) (*world, manifest, string, string) {
		t.Helper()
		w := newWorldIn(t, "dev")
		d, v := w.plan(t)

		return w, w.manifest(t), d, v
	}

	t.Run("デプロイブランチの merge を承認とする env では、environment の承認を読まずに、token の claim から記録を組む", func(t *testing.T) {
		t.Parallel()

		w, m, d, v := devSetup(t)
		got, err := buildApproval(testAPI(t, w), m, d, v, "dev", testRepo, applyRun, "", devClaims(), testDeployRef)
		require.NoError(t, err)
		assert.Equal(t, approvalRecord{
			ManifestDigest: d, VersionID: v, Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: applyRun,
			Ref: testDeployRef, SHA: testRunSHA, Actor: testActor,
		}, got)
		assert.Equal(t, []string{"/repos/o/r/actions/runs/" + applyRun}, w.githubPaths())
	})

	for name, mutate := range map[string]func(*testing.T, *world){
		"apply の run の題が別の manifest": func(_ *testing.T, w *world) {
			w.setRun(applyRun, "ops-apply dev "+testExecution+" "+strings.Repeat("0", 64)+" v1", "in_progress", "")
		},
		"apply の run が実行中でない":            func(t *testing.T, w *world) { w.setRunField(t, applyRun, "status", "completed") },
		"apply の run が別の env の workflow": func(t *testing.T, w *world) { w.setRunField(t, applyRun, "path", opsWorkflowPath("stg")) },
		"apply の run が再実行の attempt":      func(t *testing.T, w *world) { w.setRunField(t, applyRun, "run_attempt", 2) },
		"apply の run が workflow_dispatch でない": func(t *testing.T, w *world) {
			w.setRunField(t, applyRun, "event", "push")
		},
	} {
		t.Run("デプロイブランチの merge を承認とする env でも、"+name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			w, m, d, v := devSetup(t)
			mutate(t, w)
			_, err := buildApproval(testAPI(t, w), m, d, v, "dev", testRepo, applyRun, "", devClaims(), testDeployRef)
			require.ErrorIs(t, err, errNotApproved)
		})
	}
}

// devClaims は、dev の apply の run の、STS に渡した token の claim です。
func devClaims() oidcClaims {
	return oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "dev-ops-apply", Ref: testDeployRef, SHA: testRunSHA, Actor: testActor}
}

func Test_deployBranchRecord(t *testing.T) {
	t.Parallel()

	const d, v = "d", "v1"
	m := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow}}}

	t.Run("token の claim の ref・sha・actor と run の ID を、デプロイブランチの形の記録にする", func(t *testing.T) {
		t.Parallel()

		got, err := deployBranchRecord(m, d, v, "dev-ops-apply", applyRun, "", devClaims(), testDeployRef)
		require.NoError(t, err)
		assert.Equal(t, approvalRecord{
			ManifestDigest: d, VersionID: v, Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: applyRun,
			Ref: testDeployRef, SHA: testRunSHA, Actor: testActor,
		}, got)
	})

	for name, c := range map[string]struct {
		mutate     func(*oidcClaims)
		approveRun string
		deployRef  string
	}{
		"environment の claim が無い":     {func(c *oidcClaims) { c.Environment = "" }, "", testDeployRef},
		"environment の claim が別の env": {func(c *oidcClaims) { c.Environment = "stg-ops-apply" }, "", testDeployRef},
		"run の ID の claim が違う":        {func(c *oidcClaims) { c.RunID = "303" }, "", testDeployRef},
		"ref の claim が別のブランチ":         {func(c *oidcClaims) { c.Ref = "refs/heads/staging" }, "", testDeployRef},
		"ref の claim がブランチの名前だけ":      {func(c *oidcClaims) { c.Ref = "develop" }, "", testDeployRef},
		"ref の claim が無い":             {func(c *oidcClaims) { c.Ref = "" }, "", testDeployRef},
		"宣言のデプロイブランチが無い":              {func(*oidcClaims) {}, "", ""},
		"sha の claim が39桁":            {func(c *oidcClaims) { c.SHA = testRunSHA[:39] }, "", testDeployRef},
		"sha の claim が41桁":            {func(c *oidcClaims) { c.SHA = testRunSHA + "0" }, "", testDeployRef},
		"sha の claim が大文字":            {func(c *oidcClaims) { c.SHA = strings.ToUpper(testRunSHA) }, "", testDeployRef},
		"actor の claim が無い":           {func(c *oidcClaims) { c.Actor = "" }, "", testDeployRef},
		"再確認の run を渡す":                {func(*oidcClaims) {}, approveRun, testDeployRef},
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			claims := devClaims()
			c.mutate(&claims)
			_, err := deployBranchRecord(m, d, v, "dev-ops-apply", applyRun, c.approveRun, claims, c.deployRef)
			require.ErrorIs(t, err, errNotApproved)
		})
	}

	t.Run("宣言の ref も claim の ref も空なら errNotApproved", func(t *testing.T) {
		t.Parallel()

		claims := devClaims()
		claims.Ref = ""
		_, err := deployBranchRecord(m, d, v, "dev-ops-apply", applyRun, "", claims, "")
		require.ErrorIs(t, err, errNotApproved)
	})

	t.Run("manifest に approve の行があれば errMergeApprove", func(t *testing.T) {
		t.Parallel()

		withApprove := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow}, {N: 2, Action: actionApprove}}}
		_, err := deployBranchRecord(withApprove, d, v, "dev-ops-apply", applyRun, "", devClaims(), testDeployRef)
		require.ErrorIs(t, err, errMergeApprove)
	})
}

func Test_approvalBasis(t *testing.T) {
	t.Parallel()

	for env, want := range map[string]string{
		"dev": basisDeployBranch, "stg": basisEnvironment, "prd": basisEnvironment,
		"admin": basisEnvironment, "security": basisEnvironment, "log-archive": basisEnvironment,
	} {
		t.Run(env+"は"+want, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, approvalBasis(env))
		})
	}
}

func Test_checkApproval(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	d, v := w.plan(t)
	m := w.manifest(t)
	ld, err := lineDigest(m.Lines[1])
	require.NoError(t, err)
	good := approvalRecord{
		ManifestDigest: d, VersionID: v, Environment: "stg-ops-apply", Basis: basisEnvironment, RunID: applyRun, Approver: "owner",
		Reconfirmations: []reconfirmation{{Line: 2, LineDigest: ld, RunID: approveRun, Approver: "owner"}},
	}

	t.Run("同じ組の apply の承認で、approve の行の再確認をすべて含めば通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkApproval(good, m, d, v, "stg", ""))
	})

	for name, mutate := range map[string]func(*approvalRecord){
		"違う digest":      func(r *approvalRecord) { r.ManifestDigest = strings.Repeat("1", 64) },
		"違う版 ID":         func(r *approvalRecord) { r.VersionID = "v9" },
		"違う environment": func(r *approvalRecord) { r.Environment = "stg-ops-plan" },
		"run が無い":        func(r *approvalRecord) { r.RunID = "" },
		"承認者が無い":         func(r *approvalRecord) { r.Approver = "" },
		"再確認が欠ける":        func(r *approvalRecord) { r.Reconfirmations = nil },
		"再確認の行の digest が違う": func(r *approvalRecord) {
			r.Reconfirmations = []reconfirmation{{Line: 2, LineDigest: "x", RunID: approveRun, Approver: "o"}}
		},
		"approve でない行の再確認": func(r *approvalRecord) {
			r.Reconfirmations = append(r.Reconfirmations, reconfirmation{Line: 1, LineDigest: ld, RunID: approveRun, Approver: "o"})
		},
		"同じ行の再確認が2つ": func(r *approvalRecord) { r.Reconfirmations = append(r.Reconfirmations, r.Reconfirmations[0]) },
		"再確認の承認者が無い": func(r *approvalRecord) {
			r.Reconfirmations = []reconfirmation{{Line: 2, LineDigest: ld, RunID: approveRun}}
		},
		"再確認の run が apply の run": func(r *approvalRecord) { r.Reconfirmations[0].RunID = applyRun },
		"根拠の種類が無い（旧い形）":          func(r *approvalRecord) { r.Basis = "" },
		"根拠の種類がデプロイブランチ": func(r *approvalRecord) {
			r.Basis, r.Approver, r.Reconfirmations, r.Ref, r.SHA, r.Actor = basisDeployBranch, "", nil, testDeployRef, testRunSHA, testActor
		},
		"根拠の種類を知らない":         func(r *approvalRecord) { r.Basis = "other" },
		"デプロイブランチの ref を混ぜる": func(r *approvalRecord) { r.Ref = testDeployRef },
		"デプロイブランチの sha を混ぜる": func(r *approvalRecord) { r.SHA = testRunSHA },
		"起動者を混ぜる":            func(r *approvalRecord) { r.Actor = testActor },
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			r := good
			r.Reconfirmations = append([]reconfirmation(nil), good.Reconfirmations...)
			mutate(&r)
			require.ErrorIs(t, checkApproval(r, m, d, v, "stg", testDeployRef), errNotApproved)
		})
	}

	two := m
	two.Lines = slices.Clone(m.Lines)
	two.Lines[0].Action = actionApprove
	ld1, err := lineDigest(two.Lines[0])
	require.NoError(t, err)
	pair := func(runs [2]string, lines [2]int, digests [2]string) approvalRecord {
		r := good
		r.Reconfirmations = []reconfirmation{
			{Line: lines[0], LineDigest: digests[0], RunID: runs[0], Approver: "owner"},
			{Line: lines[1], LineDigest: digests[1], RunID: runs[1], Approver: "owner"},
		}

		return r
	}
	t.Run("2つの approve の行の再確認が1つの run の、行の順の記録なら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkApproval(pair([2]string{approveRun, approveRun}, [2]int{1, 2}, [2]string{ld1, ld}), two, d, v, "stg", ""))
	})

	t.Run("2つの approve の行の再確認が別々の run なら errNotApproved", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkApproval(pair([2]string{approveRun, "303"}, [2]int{1, 2}, [2]string{ld1, ld}), two, d, v, "stg", ""), errNotApproved)
	})

	t.Run("再確認が行の順に並ばなければ errNotApproved", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkApproval(pair([2]string{approveRun, approveRun}, [2]int{2, 1}, [2]string{ld, ld1}), two, d, v, "stg", ""), errNotApproved)
	})

	allowOnly := m
	allowOnly.Lines = m.Lines[:1]
	deploy := approvalRecord{
		ManifestDigest: d, VersionID: v, Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: applyRun,
		Ref: testDeployRef, SHA: testRunSHA, Actor: testActor,
	}

	t.Run("デプロイブランチの merge を承認とする env では、デプロイブランチの形の記録が通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkApproval(deploy, allowOnly, d, v, "dev", testDeployRef))
	})

	for name, mutate := range map[string]func(*approvalRecord){
		"environment の形": func(r *approvalRecord) {
			r.Basis, r.Ref, r.SHA, r.Actor, r.Approver, r.Reconfirmations = basisEnvironment, "", "", "", "owner", []reconfirmation{}
		},
		"根拠の種類が無い（旧い形）": func(r *approvalRecord) {
			r.Basis, r.Ref, r.SHA, r.Actor, r.Approver, r.Reconfirmations = "", "", "", "", "owner", []reconfirmation{}
		},
		"根拠の種類を知らない": func(r *approvalRecord) { r.Basis = "other" },
	} {
		t.Run("デプロイブランチの merge を承認とする env で、"+name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			r := deploy
			mutate(&r)
			require.ErrorIs(t, checkApproval(r, allowOnly, d, v, "dev", testDeployRef), errNotApproved)
		})
	}

	t.Run("承認者を持つ env では、approve の行の無い manifest でも、デプロイブランチの形の記録は errNotApproved", func(t *testing.T) {
		t.Parallel()

		r := deploy
		r.Environment = "stg-ops-apply"
		require.ErrorIs(t, checkApproval(r, allowOnly, d, v, "stg", testDeployRef), errNotApproved, "ref を合わせ、根拠の種類だけが違う")
	})
}

func Test_checkApprovalValues(t *testing.T) {
	t.Parallel()

	m := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow}}}
	const d, v = "d", "v1"
	deploy := approvalRecord{
		ManifestDigest: d, VersionID: v, Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: applyRun,
		Ref: testDeployRef, SHA: testRunSHA, Actor: testActor,
	}
	legacy := approvalRecord{ManifestDigest: d, VersionID: v, Environment: "stg-ops-apply", RunID: applyRun, Approver: "owner"}

	t.Run("根拠の種類と env の組を見ず、根拠の種類ごとの値を見る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkApprovalValues(deploy, m, d, v, "dev", testDeployRef))
		require.NoError(t, checkApprovalValues(legacy, m, d, v, "stg", ""))
		env := legacy
		env.Basis = basisEnvironment
		require.NoError(t, checkApprovalValues(env, m, d, v, "stg", ""))
	})

	for name, c := range map[string]struct {
		rec    approvalRecord
		mutate func(*approvalRecord)
		env    string
	}{
		"デプロイブランチの形の記録の digest が違う":      {deploy, func(r *approvalRecord) { r.ManifestDigest = "x" }, "dev"},
		"デプロイブランチの形の記録の版 ID が違う":         {deploy, func(r *approvalRecord) { r.VersionID = "v9" }, "dev"},
		"デプロイブランチの形の記録の environment が違う": {deploy, func(r *approvalRecord) { r.Environment = "dev-ops-plan" }, "dev"},
		"デプロイブランチの形の記録の run が無い":         {deploy, func(r *approvalRecord) { r.RunID = "" }, "dev"},
		"旧い形の記録の承認者が無い":                  {legacy, func(r *approvalRecord) { r.Approver = "" }, "stg"},
		"旧い形の記録がデプロイブランチの ref を持つ":       {legacy, func(r *approvalRecord) { r.Ref = testDeployRef }, "stg"},
		"旧い形の記録が sha を持つ":                {legacy, func(r *approvalRecord) { r.SHA = testRunSHA }, "stg"},
		"旧い形の記録が起動者を持つ":                  {legacy, func(r *approvalRecord) { r.Actor = testActor }, "stg"},
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			r := c.rec
			c.mutate(&r)
			require.ErrorIs(t, checkApprovalValues(r, m, d, v, c.env, refFor(c.env)), errNotApproved)
		})
	}
}

func Test_checkDeployBranchValues(t *testing.T) {
	t.Parallel()

	m := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow}}}
	good := approvalRecord{Basis: basisDeployBranch, Ref: testDeployRef, SHA: testRunSHA, Actor: testActor}

	t.Run("ref・sha・起動者を持ち、承認者と再確認を持たない記録は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkDeployBranchValues(good, m, testDeployRef))
	})

	for name, mutate := range map[string]func(*approvalRecord, *manifest){
		"ref が refs/heads/ でない":    func(r *approvalRecord, _ *manifest) { r.Ref = "refs/tags/develop" },
		"ref のブランチの名前が空":           func(r *approvalRecord, _ *manifest) { r.Ref = "refs/heads/" },
		"ref が宣言と別のデプロイブランチ":       func(r *approvalRecord, _ *manifest) { r.Ref = "refs/heads/staging" },
		"ref がブランチの名前だけ":           func(r *approvalRecord, _ *manifest) { r.Ref = "develop" },
		"sha が40桁の16進でない":          func(r *approvalRecord, _ *manifest) { r.SHA = "x" },
		"起動者が無い":                   func(r *approvalRecord, _ *manifest) { r.Actor = "" },
		"承認者を持つ":                   func(r *approvalRecord, _ *manifest) { r.Approver = "owner" },
		"再確認を持つ":                   func(r *approvalRecord, _ *manifest) { r.Reconfirmations = []reconfirmation{{Line: 1}} },
		"manifest に approve の行がある": func(_ *approvalRecord, m *manifest) { m.Lines = []manifestLine{{N: 1, Action: actionApprove}} },
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			r, mm := good, m
			mutate(&r, &mm)
			require.ErrorIs(t, checkDeployBranchValues(r, mm, testDeployRef), errNotApproved)
		})
	}
	t.Run("宣言の ref が空なら、記録の ref が何でも errNotApproved", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkDeployBranchValues(good, m, ""), errNotApproved)
	})

	t.Run("宣言の ref も記録の ref も空なら errNotApproved", func(t *testing.T) {
		t.Parallel()

		r := good
		r.Ref = ""
		require.ErrorIs(t, checkDeployBranchValues(r, m, ""), errNotApproved)
	})
}

func Test_checkReconfirmations(t *testing.T) {
	t.Parallel()

	m := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow, Argv: []string{"kms", "describe-key"}}, {N: 2, Action: actionApprove, Argv: []string{"sns", "delete-topic"}}}}
	ld, err := lineDigest(m.Lines[1])
	require.NoError(t, err)
	one := reconfirmation{Line: 2, LineDigest: ld, RunID: approveRun, Approver: "owner"}

	t.Run("approve の行の再確認をちょうど持てば通り、approve の行が無ければ再確認0件で通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkReconfirmations(approvalRecord{RunID: applyRun, Reconfirmations: []reconfirmation{one}}, m))
		require.NoError(t, checkReconfirmations(approvalRecord{RunID: applyRun}, manifest{Lines: m.Lines[:1]}))
	})

	for name, re := range map[string][]reconfirmation{
		"再確認が無い":                 {},
		"approve でない行の再確認を足す":    {{Line: 1, LineDigest: ld, RunID: approveRun, Approver: "owner"}, one},
		"再確認の run が apply の run": {{Line: 2, LineDigest: ld, RunID: applyRun, Approver: "owner"}},
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, checkReconfirmations(approvalRecord{RunID: applyRun, Reconfirmations: re}, m), errNotApproved)
		})
	}
}

func Test_reconfirmRun(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*world, manifest, string, string, []string) {
		t.Helper()
		w := newWorld(t)
		d, v := w.plan(t)
		m := w.manifest(t)
		ld, err := lineDigest(m.Lines[1])
		require.NoError(t, err)

		return w, m, d, v, []string{ld}
	}

	t.Run("正しい再確認の run の承認者を返す", func(t *testing.T) {
		t.Parallel()

		w, m, d, v, digests := setup(t)
		got, err := reconfirmRun(testAPI(t, w), m, d, v, "stg", testRepo, applyRun, approveRun, digests)
		require.NoError(t, err)
		assert.Equal(t, "owner", got)
	})

	for name, run := range map[string]string{"無い": "", "apply の run と同じ": applyRun} {
		t.Run("再確認の run が"+name+"なら、読まずに errNotApproved", func(t *testing.T) {
			t.Parallel()

			w, m, d, v, digests := setup(t)
			_, err := reconfirmRun(testAPI(t, w), m, d, v, "stg", testRepo, applyRun, run, digests)
			require.ErrorIs(t, err, errNotApproved)
		})
	}

	t.Run("行の digest の集合が違えば errNotApproved", func(t *testing.T) {
		t.Parallel()

		w, m, d, v, _ := setup(t)
		_, err := reconfirmRun(testAPI(t, w), m, d, v, "stg", testRepo, applyRun, approveRun, []string{strings.Repeat("0", 64)})
		require.ErrorIs(t, err, errNotApproved)
	})
}
