package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun/tooltest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 手元の apply の入口（localapply.go）のテスト。 v1.0.0 で削除: #141

const (
	breakGlassIdentity = account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-break-glass/owner\n"
	otherSHA           = "fedcba9876543210fedcba9876543210fedcba98"
	originRefs         = "refs/remotes/origin/admin\nrefs/remotes/origin/release/v0.2.0\nrefs/remotes/origin/feature/x\n"
	releaseRef         = "refs/remotes/origin/release/v0.2.0"
)

// newLocalFlow は、手元の apply の入口の偽の道具と、分岐の宣言を置いたリポジトリ直下を作る。既定の呼び出し元は break-glass の
// role の session、作業ツリーは未コミットの変更なし、HEAD は release の線に含まれる。
func newLocalFlow(t *testing.T, knobs map[string]string) *flow {
	t.Helper()
	k := map[string]string{
		stepCallerIdentity + ".out": breakGlassIdentity,
		stepLocalStatus + ".out":    "",
		stepLocalHead + ".out":      commitSHA + "\n",
		stepLocalRefs + ".out":      originRefs,
		stepLocalContains + ".out":  releaseRef + "\nrefs/remotes/origin/feature/x\n",
	}
	for name, v := range knobs {
		k[name] = v
	}
	f := newFlow(t, k)
	f.state = filepath.Join(filepath.Dir(filepath.Dir(f.state)), "local", "apply", "admin-identity.json")
	writeRepo(t, f.d.root, map[string]string{branchdecl.File: branchesOK})
	return f
}

// localPlan は、local.mk の local-plan-admin-* と同じ順で段を起動し、落ちた段で止まる。
func (f *flow) localPlan() error {
	steps := [][]string{
		{"ci-prepare", "-mode", ciModeLocal, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "tabp-admin-breakglass", "-base", f.base, "-header", f.header, "-state", f.state},
		{"local-tree", "-state", f.state},
		{"ci-init", "-state", f.state},
		{"ci-plan", "-state", f.state},
		{"ci-policy", "-state", f.state, "-work", "tmp/local/policy", "-policy", f.policy, "-decl", fileWith(f.t, "{}"),
			"-layer", fileWith(f.t, "{}"), "-namespace", "plan.p"},
		{"local-seal", "-state", f.state},
	}
	for _, s := range steps {
		if err := f.step(s[0], s[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// localApply は、local.mk の local-apply-admin-* と同じ順で段を起動し、落ちた段で止まる。
func (f *flow) localApply() error {
	if err := f.step("local-verify", "-state", f.state); err != nil {
		return err
	}
	if err := f.step("local-caller", "-state", f.state); err != nil {
		return err
	}
	return f.step("local-apply", "-state", f.state, "-timeout", "5s")
}

func (f *flow) localState() ciState {
	f.t.Helper()
	s, err := loadCIState(f.state)
	require.NoError(f.t, err)
	return s
}

func Test_localGit(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("stdin で値を渡し、stdout を返す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			out, err := localGit(f.d, f.d.environ, stepLocalFetch, "spec\n")
			require.NoError(t, err)
			assert.Empty(t, out)
			assert.Equal(t, "spec\n", readKnob(t, f.k, stepLocalFetch+".stdin"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("非ゼロで終われば errLocalGit で、終了コード 2", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".rc": "128"})
			_, err := localGit(f.d, f.d.environ, stepLocalStatus, "")
			require.ErrorIs(t, err, errLocalGit)
			assert.Equal(t, 2, exitCode(err))
		})

		t.Run("起動できなければ ErrTool", func(t *testing.T) {
			t.Parallel()
			_, err := localGit(deps{tool: tooltest.Missing, root: t.TempDir(), stderr: &bytes.Buffer{}}, nil, stepLocalStatus, "")
			require.ErrorIs(t, err, toolrun.ErrTool)
		})
	})
}

func Test_localDeploy(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("env のデプロイブランチと、そこへ変更を運ぶ線を返す", func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeRepo(t, root, map[string]string{branchdecl.File: branchesOK})
			dep, err := localDeploy(root, "admin")
			require.NoError(t, err)
			assert.Equal(t, "admin", dep.Branch)
			assert.Equal(t, []string{"release/"}, dep.From)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("宣言が無ければ errLocalRefs", func(t *testing.T) {
			t.Parallel()
			_, err := localDeploy(t.TempDir(), "admin")
			require.ErrorIs(t, err, errLocalRefs)
		})

		t.Run("デプロイブランチを持たない env は errLocalRefs", func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeRepo(t, root, map[string]string{branchdecl.File: branchesOK})
			_, err := localDeploy(root, "sandbox")
			require.ErrorIs(t, err, errLocalRefs)
		})
	})
}

func Test_fetchRefspecs(t *testing.T) {
	t.Parallel()

	t.Run("線は glob、デプロイブランチは名前で、origin の ref へ fetch する", func(t *testing.T) {
		t.Parallel()
		got := fetchRefspecs(branchdecl.DeployBranch{Branch: "admin", From: []string{"release/", "hotfix/"}})
		assert.Equal(t, "+refs/heads/release/*:refs/remotes/origin/release/*\n"+
			"+refs/heads/hotfix/*:refs/remotes/origin/hotfix/*\n"+
			"+refs/heads/admin:refs/remotes/origin/admin\n", got)
	})
}

func Test_allowedRef(t *testing.T) {
	t.Parallel()

	dep := branchdecl.DeployBranch{Branch: "admin", From: []string{"release/"}}
	for ref, want := range map[string]bool{
		"refs/remotes/origin/admin":          true,
		"refs/remotes/origin/release/v0.2.0": true,
		"refs/remotes/origin/release/":       false,
		"refs/remotes/origin/admin-x":        false,
		"refs/remotes/origin/feature/x":      false,
		"refs/remotes/upstream/admin":        false,
		"refs/heads/release/v0.2.0":          false,
		"":                                   false,
	} {
		t.Run(ref+" の判定", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, allowedRef(dep, ref))
		})
	}
}

func Test_localTreeCheck(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("線とデプロイブランチを fetch し、HEAD と辿れる ref を返す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			commit, ref, err := localTreeCheck(f.d, "admin")
			require.NoError(t, err)
			assert.Equal(t, commitSHA, commit)
			assert.Equal(t, releaseRef, ref)
			assert.Equal(t, "+refs/heads/release/*:refs/remotes/origin/release/*\n+refs/heads/admin:refs/remotes/origin/admin\n",
				readKnob(t, f.k, stepLocalFetch+".stdin"))
		})

		t.Run("デプロイブランチだけに含まれる HEAD も受ける", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalContains + ".out": "refs/remotes/origin/admin\n"})
			_, ref, err := localTreeCheck(f.d, "admin")
			require.NoError(t, err)
			assert.Equal(t, "refs/remotes/origin/admin", ref)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("未コミットの変更があれば fetch せずに errLocalDirty で、終了コード 1", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".out": "?? new.tf\n"})
			_, _, err := localTreeCheck(f.d, "admin")
			require.ErrorIs(t, err, errLocalDirty)
			assert.Equal(t, 1, exitCode(err))
			assert.NotContains(t, f.calls(), stepLocalFetch)
		})

		for name, contains := range map[string]string{
			"線にもデプロイブランチにも無い": "refs/remotes/origin/feature/x\n",
			"どの ref にも含まれない":  "",
		} {
			t.Run(name+" HEAD は errLocalUnreachable で、終了コード 1", func(t *testing.T) {
				t.Parallel()
				f := newLocalFlow(t, map[string]string{stepLocalContains + ".out": contains})
				_, _, err := localTreeCheck(f.d, "admin")
				require.ErrorIs(t, err, errLocalUnreachable)
				assert.Equal(t, 1, exitCode(err))
			})
		}

		for name, refs := range map[string]string{
			"fetch の後に線もデプロイブランチも無ければ": "refs/remotes/origin/feature/x\n",
			"origin の ref が1つも無ければ":    "",
		} {
			t.Run(name+"、辿れないとは言わずに errLocalRefs で、終了コード 2", func(t *testing.T) {
				t.Parallel()
				f := newLocalFlow(t, map[string]string{stepLocalRefs + ".out": refs, stepLocalContains + ".out": ""})
				_, _, err := localTreeCheck(f.d, "admin")
				require.ErrorIs(t, err, errLocalRefs)
				assert.NotErrorIs(t, err, errLocalUnreachable)
				assert.Equal(t, 2, exitCode(err))
			})
		}

		t.Run("fetch が落ちれば errLocalRefs", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalFetch + ".rc": "128"})
			_, _, err := localTreeCheck(f.d, "admin")
			require.ErrorIs(t, err, errLocalRefs)
			assert.NotContains(t, f.calls(), stepLocalContains)
		})

		t.Run("HEAD を含む ref が origin の ref の一覧に無ければ errLocalGit", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalContains + ".out": "refs/remotes/origin/release/v9.9.9\n"})
			_, _, err := localTreeCheck(f.d, "admin")
			require.ErrorIs(t, err, errLocalGit)
		})

		t.Run("分岐の宣言が無ければ git を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, os.Remove(filepath.Join(f.d.root, filepath.FromSlash(branchdecl.File))))
			_, _, err := localTreeCheck(f.d, "admin")
			require.ErrorIs(t, err, errLocalRefs)
			assert.Empty(t, f.calls())
		})
	})
}

func Test_localSameTree(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("HEAD が want なら commit を返す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			got, err := localSameTree(f.d, f.d.environ, commitSHA)
			require.NoError(t, err)
			assert.Equal(t, commitSHA, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("HEAD が want でなければ errLocalStale", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalHead + ".out": otherSHA + "\n"})
			_, err := localSameTree(f.d, f.d.environ, commitSHA)
			require.ErrorIs(t, err, errLocalStale)
		})

		t.Run("未コミットの変更があれば HEAD を読まずに errLocalDirty", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".out": " M main.tf\n"})
			_, err := localSameTree(f.d, f.d.environ, commitSHA)
			require.ErrorIs(t, err, errLocalDirty)
			assert.NotContains(t, f.calls(), stepLocalHead)
		})

		for name, head := range map[string]string{"空": "", "commit でない": "HEAD\n"} {
			t.Run("rev-parse の出力が"+name+"なら errLocalGit", func(t *testing.T) {
				t.Parallel()
				f := newLocalFlow(t, map[string]string{stepLocalHead + ".out": head})
				_, err := localSameTree(f.d, f.d.environ, "")
				require.ErrorIs(t, err, errLocalGit)
			})
		}
	})
}

func Test_breakGlassAccount(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("同じアカウントの break-glass の role の session ならアカウント ID を返す", func(t *testing.T) {
			t.Parallel()
			got, err := breakGlassAccount(strings.TrimSpace(breakGlassIdentity), "tabp")
			require.NoError(t, err)
			assert.Equal(t, account, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, arn := range map[string]string{
			"CI の role":              "arn:aws:sts::" + account + ":assumed-role/tabp-admin-ci-apply-identity/gha",
			"名前の末尾が違う role":          "arn:aws:sts::" + account + ":assumed-role/tabp-break-glass-x/owner",
			"名前の先頭が違う role":          "arn:aws:sts::" + account + ":assumed-role/xtabp-break-glass/owner",
			"別の project の role":      "arn:aws:sts::" + account + ":assumed-role/other-break-glass/owner",
			"別のアカウントの role":          "arn:aws:sts::111111111111:assumed-role/tabp-break-glass/owner",
			"break-glass の IAM user": "arn:aws:iam::" + account + ":user/break-glass/break-glass-1",
			"root":                   "arn:aws:iam::" + account + ":root",
			"session の名前が無い":         "arn:aws:sts::" + account + ":assumed-role/tabp-break-glass/",
			"session の名前に / を含む":     "arn:aws:sts::" + account + ":assumed-role/tabp-break-glass/a/b",
			"role の ARN そのもの":        "arn:aws:iam::" + account + ":role/break-glass/tabp-break-glass",
		} {
			t.Run(name+"は errLocalCaller で、終了コード 1", func(t *testing.T) {
				t.Parallel()
				_, err := breakGlassAccount(account+"\t"+arn, "tabp")
				require.ErrorIs(t, err, errLocalCaller)
				assert.Equal(t, 1, exitCode(err))
			})
		}

		for name, identity := range map[string]string{
			"空":              "",
			"欄が1つ":           account,
			"アカウント ID の形が違う": "1234\tarn:aws:sts::1234:assumed-role/tabp-break-glass/owner",
		} {
			t.Run("呼び出し元が"+name+"なら errIdentity", func(t *testing.T) {
				t.Parallel()
				_, err := breakGlassAccount(identity, "tabp")
				require.ErrorIs(t, err, errIdentity)
			})
		}

		t.Run("project の形が違えば errToken", func(t *testing.T) {
			t.Parallel()
			_, err := breakGlassAccount(strings.TrimSpace(breakGlassIdentity), "tabp/x")
			require.ErrorIs(t, err, errToken)
		})
	})

	// 写しと正本のずれを検出する検査は、正本の実物を読んでよい（ADR-0702 決定17）。
	t.Run("usecases/organization-baseline の break-glass の role 名の規則と一致する", func(t *testing.T) {
		t.Parallel()
		tf, err := os.ReadFile(filepath.Join("..", "..", "usecases", "organization-baseline", "main.tf"))
		require.NoError(t, err)
		assert.Regexp(t, `break_glass_role_name\s*=\s*"\$\{var\.project\}`+breakGlassRoleSuffix+`"`, string(tf))
	})
}

func Test_localReady(t *testing.T) {
	t.Parallel()

	ready := ciState{Mode: ciModeLocal, Done: []string{stagePrepare, stageSeal}, PlanSHA: "x"}
	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("段がすべて終わっていれば成功する", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, localReady(ready, stagePrepare, stageSeal))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			s      ciState
			stages []string
		}{
			"CI の apply の入口の state":   {ciState{Mode: ciModeApply, Done: ready.Done, PlanSHA: "x"}, []string{stagePrepare}},
			"失敗した段がある":                {ciState{Mode: ciModeLocal, Done: ready.Done, PlanSHA: "x", Stage: stagePolicy}, []string{stagePrepare}},
			"終わっていない段がある":             {ready, []string{stagePrepare, stagePolicy}},
			"seal を求めるのに SHA-256 が無い": {ciState{Mode: ciModeLocal, Done: ready.Done}, []string{stageSeal}},
		} {
			t.Run(name+"なら errLocalNotReady で、終了コード 2", func(t *testing.T) {
				t.Parallel()
				err := localReady(c.s, c.stages...)
				require.ErrorIs(t, err, errLocalNotReady)
				assert.Equal(t, 2, exitCode(err))
			})
		}
	})
}

func Test_localPlanIntact(t *testing.T) {
	t.Parallel()

	plan := func(t *testing.T) (ciState, string) {
		t.Helper()
		p := fileWith(t, "tfplan\n")
		sha, err := fileSHA256(p, os.ReadFile)
		require.NoError(t, err)
		return ciState{TFPlan: p, PlanSHA: sha}, p
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("SHA-256 が同じなら成功する", func(t *testing.T) {
			t.Parallel()
			s, _ := plan(t)
			require.NoError(t, localPlanIntact(s))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("中身が変われば errLocalStale で、終了コード 1", func(t *testing.T) {
			t.Parallel()
			s, p := plan(t)
			require.NoError(t, os.WriteFile(p, []byte("other\n"), 0o600))
			err := localPlanIntact(s)
			require.ErrorIs(t, err, errLocalStale)
			assert.Equal(t, 1, exitCode(err))
		})

		t.Run("ファイルが無ければ errLocalStale", func(t *testing.T) {
			t.Parallel()
			s, p := plan(t)
			require.NoError(t, os.Remove(p))
			require.ErrorIs(t, localPlanIntact(s), errLocalStale)
		})
	})
}

func Test_localTreeStep(t *testing.T) {
	t.Parallel()

	prepare := func(f *flow, mode string) {
		f.t.Helper()
		require.NoError(f.t, f.step("ci-prepare", "-mode", mode, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "tabp-admin-breakglass", "-base", f.base, "-header", f.header, "-state", f.state))
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("HEAD の commit を state に残し、辿れる ref を出す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			prepare(f, ciModeLocal)
			require.NoError(t, f.step("local-tree", "-state", f.state))
			s := f.localState()
			assert.Equal(t, commitSHA, s.Commit)
			assert.Contains(t, s.Done, stageTree)
			assert.Contains(t, f.stdout.String(), "commit "+commitSHA+" は "+releaseRef+" から辿れます\n")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("local-tree を飛ばせば init しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			prepare(f, ciModeLocal)
			require.ErrorIs(t, f.step("ci-init", "-state", f.state), errCIState)
			assert.NotContains(t, f.calls(), stepCIInit)
		})

		t.Run("CI の入口の state では git を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			prepare(f, ciModePlan)
			require.ErrorIs(t, f.step("local-tree", "-state", f.state), errLocalNotReady)
			assert.NotContains(t, f.calls(), "git-")
		})

		t.Run("未コミットの変更があれば commit を残さず、init しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".out": " M main.tf\n"})
			require.ErrorIs(t, f.localPlan(), errLocalDirty)
			assert.Empty(t, f.localState().Commit)
			assert.NotContains(t, f.calls(), stepCIInit)
		})

		t.Run("state が無ければ errCIState", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.ErrorIs(t, f.step("local-tree", "-state", f.state), errCIState)
		})
	})
}

func Test_localSealStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("plan のファイルの SHA-256 を残し、件数・変わる resource・全文の置き場を出す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			s := f.localState()
			want, err := fileSHA256(s.TFPlan, os.ReadFile)
			require.NoError(t, err)
			assert.Equal(t, want, s.PlanSHA)
			assert.Contains(t, s.Done, stageSeal)
			out := f.stdout.String()
			assert.Contains(t, out, "plan: "+s.Summary+"\n")
			assert.Contains(t, out, "変わる resource（1 件）:\n  create a.b\n")
			assert.Contains(t, out, "全文（人の読む差分を含む）: "+s.Out+"\n")
			info, err := os.Stat(filepath.Dir(f.state))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "全文の置き場は所有者だけが開ける")
			info, err = os.Stat(s.Out)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})

		t.Run("CI の apply の入口と同じく lock を取って plan し、出力の Bucket に置かない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			calls := f.calls()
			assert.Contains(t, calls, stepCIPlanLock+" ")
			assert.NotContains(t, calls, stepCIPlanNoLock)
			assert.NotContains(t, calls, stepCIPutObject)
			assert.Contains(t, calls, "profile=tabp-admin-breakglass")
			assert.Empty(t, f.localState().OutBucket)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("plan の間に HEAD が動けば errLocalStale", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalHead + ".2.out": otherSHA + "\n"})
			require.ErrorIs(t, f.localPlan(), errLocalStale)
			assert.Empty(t, f.localState().PlanSHA)
		})

		t.Run("plan の間に作業ツリーが変われば errLocalDirty", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".2.out": "?? x\n"})
			require.ErrorIs(t, f.localPlan(), errLocalDirty)
			assert.Empty(t, f.localState().PlanSHA)
		})

		t.Run("Policy を通らなければ ci-policy で止まり、seal は errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepCIConftest + ".out": `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"[P-1] x"}]}]`})
			require.Error(t, f.localPlan())
			require.ErrorIs(t, f.step("local-seal", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.localState().PlanSHA)
		})
	})
}

func Test_localVerifyStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("plan のときのままなら verify の段を残す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, f.step("local-verify", "-state", f.state))
			assert.Contains(t, f.localState().Done, stageVerify)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			knobs map[string]string
			want  error
		}{
			"plan の後に HEAD が動けば": {map[string]string{stepLocalHead + ".3.out": otherSHA + "\n"}, errLocalStale},
			"plan の後に作業ツリーが変われば": {map[string]string{stepLocalStatus + ".3.out": " M main.tf\n"}, errLocalDirty},
		} {
			t.Run(name+"、apply の段へ進まない", func(t *testing.T) {
				t.Parallel()
				f := newLocalFlow(t, c.knobs)
				require.NoError(t, f.localPlan())
				require.ErrorIs(t, f.localApply(), c.want)
				assert.NotContains(t, f.calls(), stepCIApply)
				assert.NotContains(t, f.localState().Done, stageVerify)
			})
		}

		t.Run("plan のファイルが変われば errLocalStale", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, os.WriteFile(f.localState().TFPlan, []byte("other\n"), 0o600))
			require.ErrorIs(t, f.step("local-verify", "-state", f.state), errLocalStale)
		})

		t.Run("state が無ければ errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.ErrorIs(t, f.step("local-verify", "-state", f.state), errLocalNotReady)
		})

		t.Run("CI の apply の入口の state なら errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
				"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
			require.ErrorIs(t, f.step("local-verify", "-state", f.state), errLocalNotReady)
		})

		t.Run("前の試みが残した確認の印を、確かめ直せなければ残さない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepLocalStatus + ".4.out": " M main.tf\n"})
			require.NoError(t, f.localPlan())
			require.NoError(t, f.step("local-verify", "-state", f.state))
			require.NoError(t, f.step("local-caller", "-state", f.state))
			require.ErrorIs(t, f.step("local-verify", "-state", f.state), errLocalDirty)
			done := f.localState().Done
			assert.NotContains(t, done, stageVerify)
			assert.NotContains(t, done, stageCaller)
			require.ErrorIs(t, f.step("local-apply", "-state", f.state), errLocalNotReady)
			assert.NotContains(t, f.calls(), stepCIApply)
		})
	})
}

func Test_localCallerStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("break-glass の role の session なら caller の段を残す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, f.step("local-verify", "-state", f.state))
			require.NoError(t, f.step("local-caller", "-state", f.state))
			assert.Contains(t, f.localState().Done, stageCaller)
			assert.Equal(t, 2, strings.Count(f.calls(), stepCallerIdentity+" "))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, identity := range map[string]string{
			"CI の role":     account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-admin-ci-apply-identity/gha\n",
			"名前の末尾が違う role": account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-break-glass-x/owner\n",
			"別のアカウントの role": "111111111111\tarn:aws:sts::111111111111:assumed-role/tabp-break-glass/owner\n",
			"root":          account + "\tarn:aws:iam::" + account + ":root\n",
		} {
			t.Run("plan の後に呼び出し元が"+name+"なら errLocalCaller で、apply しない", func(t *testing.T) {
				t.Parallel()
				f := newLocalFlow(t, map[string]string{stepCallerIdentity + ".2.out": identity})
				require.NoError(t, f.localPlan())
				require.ErrorIs(t, f.localApply(), errLocalCaller)
				assert.NotContains(t, f.calls(), stepCIApply)
				assert.NotContains(t, f.localState().Done, stageCaller)
			})
		}

		t.Run("verify の段が終わっていなければ aws を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.ErrorIs(t, f.step("local-caller", "-state", f.state), errLocalNotReady)
			assert.Equal(t, 1, strings.Count(f.calls(), stepCallerIdentity+" "))
		})

		t.Run("呼び出し元を取れなければ失敗する", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepCallerIdentity + ".rc": "0"})
			require.NoError(t, f.localPlan())
			require.NoError(t, os.WriteFile(filepath.Join(f.k, stepCallerIdentity+".rc"), []byte("255"), 0o600))
			require.NoError(t, f.step("local-verify", "-state", f.state))
			require.ErrorIs(t, f.step("local-caller", "-state", f.state), errLocalAWS)
		})
	})
}

func Test_localApplyStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("保存した plan のファイルだけを apply し、state と plan を消して全文を残す", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			s := f.localState()
			require.NoError(t, f.localApply())
			assert.Contains(t, f.calls(), stepCIApply+" ")
			assert.Contains(t, f.calls(), "apply=-input=false -no-color -json "+s.TFPlan)
			assert.Contains(t, f.stdout.String(), "apply の終了コード: 0\n")
			assert.Contains(t, f.stdout.String(), "全文: "+s.Out+"\n")
			assert.Contains(t, f.stdout.String(), "✅ commit "+commitSHA+" の plan を apply しました")
			assert.NoFileExists(t, f.state)
			assert.NoFileExists(t, s.TFPlan)
			assert.NoFileExists(t, s.JSON)
			assert.Contains(t, readKnob(t, filepath.Dir(s.Out), filepath.Base(s.Out)), applySecret)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("同じ plan を2度目には当てない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, f.localApply())
			require.ErrorIs(t, f.localApply(), errLocalNotReady)
			require.ErrorIs(t, f.step("local-apply", "-state", f.state), errLocalNotReady)
			assert.Equal(t, 1, strings.Count(f.calls(), stepCIApply+" "))
		})

		t.Run("apply が落ちても state を消し、errApplyFailed で、終了コード 1", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, map[string]string{stepCIApply + ".rc": "1"})
			require.NoError(t, f.localPlan())
			err := f.localApply()
			require.ErrorIs(t, err, errApplyFailed)
			assert.Equal(t, 1, exitCode(err))
			assert.NoFileExists(t, f.state)
			require.ErrorIs(t, f.localApply(), errLocalNotReady)
		})

		t.Run("確認の段の後に plan のファイルが変われば apply しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, f.step("local-verify", "-state", f.state))
			require.NoError(t, f.step("local-caller", "-state", f.state))
			require.NoError(t, os.WriteFile(f.localState().TFPlan, []byte("other\n"), 0o600))
			require.ErrorIs(t, f.step("local-apply", "-state", f.state), errLocalStale)
			assert.NotContains(t, f.calls(), stepCIApply)
			assert.FileExists(t, f.state)
		})

		t.Run("確認の段を飛ばせば apply しない", func(t *testing.T) {
			t.Parallel()
			f := newLocalFlow(t, nil)
			require.NoError(t, f.localPlan())
			require.NoError(t, f.step("local-verify", "-state", f.state))
			require.ErrorIs(t, f.step("local-apply", "-state", f.state), errLocalNotReady)
			assert.NotContains(t, f.calls(), stepCIApply)
		})

		t.Run("正でない timeout は errUsage", func(t *testing.T) {
			t.Parallel()
			_, err := localApplyStep([]string{"-state", "s", "-timeout", "0s"}, testDeps(nil), &bytes.Buffer{})
			require.ErrorIs(t, err, errUsage)
		})
	})
}
