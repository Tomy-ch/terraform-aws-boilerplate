package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/lintreport"
)

var opsEnvs = environments{
	names: []string{"stg-ops-plan", "stg-ops-approve", "stg-ops-apply", "stg-ops-verify"},
}

var opsWorkflow = strings.Join([]string{
	"name: Ops Migrate stg",
	"run-name: ops-${{ inputs.mode }} stg",
	"on:",
	"  workflow_dispatch:",
	"    inputs:",
	"      mode:",
	"        type: string",
	"permissions:",
	"  contents: read",
	"jobs:",
	"  gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make -k infra-code-gate RUNNER_MODE=host",
	"",
	"  plan:",
	"    needs: gate",
	"    if: ${{ needs.gate.result == 'success' && inputs.mode == 'plan' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: stg-ops-plan",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - uses: ./.github/actions/setup-mise",
	"        with:",
	"          tools: go",
	"      - name: Plan",
	"        env:",
	"          CI_ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}",
	"          CI_OPS_MIGRATION: ${{ inputs.migration }}",
	"        run: make ci-opsplan-stg RUNNER_MODE=host",
	"",
	"  approve:",
	"    if: ${{ inputs.mode == 'approve' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: stg-ops-approve",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - name: Check",
	"        env:",
	"          DIGEST: ${{ inputs.digest }}",
	"        run: echo \"$DIGEST\"",
	"",
	"  apply:",
	"    needs: gate",
	"    if: ${{ needs.gate.result == 'success' && inputs.mode == 'apply' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: stg-ops-apply",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"      actions: read",
	"    steps:",
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - name: Apply",
	"        env:",
	"          CI_OPS_DIGEST: ${{ inputs.digest }}",
	"          GITHUB_TOKEN: ${{ github.token }}",
	"        run: make ci-opsapply-stg RUNNER_MODE=host",
	"",
	"  verify:",
	"    needs: gate",
	"    if: ${{ needs.gate.result == 'success' && inputs.mode == 'verify' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: stg-ops-verify",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Verify",
	"        env:",
	"          CI_OPS_LEDGER_KEY_ARN: ${{ secrets.OPS_LEDGER_KEY_ARN }}",
	"        run: make ci-opsverify-stg RUNNER_MODE=host",
	"",
}, "\n")

func opsInfo(src string) workflowInfo {
	w := infoOf(src)
	w.file = "ops-migrate-stg.yaml"
	w.envs = opsEnvs
	return w
}

func opsJob(t *testing.T, src, id string) []lintreport.Finding {
	t.Helper()
	job := jobOf(t, src, id)
	w := opsInfo(src)
	values, _, ok := permissionsBlock(job.Lines, "    ")
	require.True(t, ok)
	return checkOpsJob(w.file, job, values, opsKindOf(job), w)
}

func Test_opsKindOf(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("job が走らせる ops の入口の種別を返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.OpsPlan, opsKindOf(jobOf(t, opsWorkflow, "plan")))
			assert.Equal(t, cientry.OpsApply, opsKindOf(jobOf(t, opsWorkflow, "apply")))
			assert.Equal(t, cientry.OpsVerify, opsKindOf(jobOf(t, opsWorkflow, "verify")))
		})

		t.Run("ops の入口を持たない job とコメントと step の名前の字面は空を返す", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, opsKindOf(jobOf(t, opsWorkflow, "gate")))
			assert.Empty(t, opsKindOf(jobOf(t, opsWorkflow, "approve")))
			src := replaced(t, opsWorkflow, "      - run: make -k infra-code-gate RUNNER_MODE=host",
				"      # make ci-opsplan-stg\n      - name: make ci-opsapply-stg\n        run: make -k infra-code-gate RUNNER_MODE=host")
			assert.Empty(t, opsKindOf(jobOf(t, src, "gate")))
		})
	})
}

func Test_opsApproveEnv(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("接尾辞 -ops-approve の前の env を返す", func(t *testing.T) {
			t.Parallel()
			env, ok := opsApproveEnv("log-archive-ops-approve")
			assert.True(t, ok)
			assert.Equal(t, "log-archive", env)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("接尾辞を持たないか env が空なら偽を返す", func(t *testing.T) {
			t.Parallel()
			for _, name := range []string{"stg-ops-apply", "-ops-approve", "ops-approve"} {
				_, ok := opsApproveEnv(name)
				assert.False(t, ok, name)
			}
		})
	})
}

func Test_checkOpsJob(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("決まった形の plan・apply・verify の job は違反を出さない", func(t *testing.T) {
			t.Parallel()
			for _, id := range []string{"plan", "apply", "verify"} {
				got := opsJob(t, opsWorkflow, id)
				assert.Empty(t, got, id)
			}
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("apply でない job の actions: read を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "    environment: stg-ops-verify\n    permissions:\n      contents: read\n",
				"    environment: stg-ops-verify\n    permissions:\n      contents: read\n      actions: read\n")
			got := opsJob(t, src, "verify")
			assert.Contains(t, messages(got), "actions: read は apply の job だけが置けます")
		})

		t.Run("ほかの書き込みの権限を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "      id-token: write\n      actions: read\n", "      id-token: write\n      actions: write\n")
			got := opsJob(t, src, "apply")
			assert.Contains(t, messages(got), "（actions: write）")
		})

		t.Run("workflow_dispatch のほかの起動を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "on:\n  workflow_dispatch:\n", "on:\n  push:\n  workflow_dispatch:\n")
			got := opsJob(t, src, "plan")
			assert.Contains(t, messages(got), "起動は workflow_dispatch だけにしてください（push, workflow_dispatch）")
		})

		t.Run("入口が2回なら落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "        run: make ci-opsplan-stg RUNNER_MODE=host",
				"        run: make ci-opsplan-stg RUNNER_MODE=host\n      - run: make ci-opsplan-stg RUNNER_MODE=host")
			got := opsJob(t, src, "plan")
			assert.Contains(t, messages(got), "make ci-opsplan-<env> を1回だけ走らせてください（2 回）")
		})

		t.Run("入口の env と environment が違えば落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "make ci-opsplan-stg", "make ci-opsplan-prd")
			got := opsJob(t, src, "plan")
			assert.Contains(t, messages(got), "environment stg-ops-plan が、入口の role の prd-ops-plan と一致しません")
		})

		t.Run("検出の job を待たなければ落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "  plan:\n    needs: gate\n    if: ${{ needs.gate.result == 'success' && inputs.mode == 'plan' }}\n", "  plan:\n")
			got := opsJob(t, src, "plan")
			assert.Contains(t, messages(got), "make infra-code-gate を走らせる job を同じ workflow の中に置いてください")
		})

		t.Run("checkout が資格情報を残せば落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          persist-credentials: false\n      - name: Apply",
				"      - uses: actions/checkout@0000000000000000000000000000000000000000\n      - name: Apply")
			got := opsJob(t, src, "apply")
			assert.Contains(t, messages(got), "persist-credentials: false")
		})
	})
}

func Test_checkOpsEnvironment(t *testing.T) {
	t.Parallel()

	finding := formatted

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("字面で一致し宣言に在れば違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkOpsEnvironment(jobOf(t, opsWorkflow, "plan"), "stg-ops-plan", opsEnvs, finding))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("environment が無いか式なら落とす", func(t *testing.T) {
			t.Parallel()
			for _, to := range []string{"", "    environment: ${{ inputs.env }}\n"} {
				src := replaced(t, opsWorkflow, "    environment: stg-ops-plan\n", to)
				got := checkOpsEnvironment(jobOf(t, src, "plan"), "stg-ops-plan", opsEnvs, finding)
				assert.Contains(t, messages(got), "environment を字面で stg-ops-plan と宣言してください", to)
			}
		})

		t.Run("宣言に無ければ落とす", func(t *testing.T) {
			t.Parallel()
			got := checkOpsEnvironment(jobOf(t, opsWorkflow, "plan"), "stg-ops-plan", environments{names: []string{"x"}}, finding)
			assert.Contains(t, messages(got), "environment stg-ops-plan が environments.json にありません")
		})
	})
}

func Test_checkOpsLines(t *testing.T) {
	t.Parallel()

	finding := formatted
	linesOf := func(t *testing.T, src string) []lintreport.Finding {
		t.Helper()
		job := jobOf(t, src, "plan")
		entry := kindEntries(job, cientry.OpsPlan)
		require.Len(t, entry, 1)
		return checkOpsLines(job, cientry.OpsPlan, entry[0], finding)
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入口のほかに CI の入口と terraform を持たなければ違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, linesOf(t, opsWorkflow))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := map[string]struct{ add, want string }{
			"資格情報の入口":    {"      - run: make ci-aws-credentials CI_ENV=stg CI_ROLE=ops-plan RUNNER_MODE=host", "make ci-aws-credentials と make ci-assume-denied を使わないでください"},
			"拒否の確認":      {"      - run: make ci-assume-denied CI_ENV=stg RUNNER_MODE=host", "make ci-aws-credentials と make ci-assume-denied を使わないでください"},
			"ほかの CI の入口": {"      - run: make ci-plan-stg-workload RUNNER_MODE=host", "ほかに CI の入口を走らせないでください"},
			"terraform":  {"      - run: terraform plan", "terraform を走らせないでください"},
		}
		for name, c := range cases {
			t.Run(name+"を落とす", func(t *testing.T) {
				t.Parallel()
				src := replaced(t, opsWorkflow, "      - name: Plan\n", c.add+"\n      - name: Plan\n")
				assert.Contains(t, messages(linesOf(t, src)), c.want)
			})
		}
	})
}

func Test_checkOpsHidden(t *testing.T) {
	t.Parallel()

	finding := formatted
	hidden := func(t *testing.T, src, id, kind string) []lintreport.Finding {
		t.Helper()
		job := jobOf(t, src, id)
		entry := kindEntries(job, kind)
		require.Len(t, entry, 1)
		return checkOpsHidden(job, kind, entry[0], opsInfo(src), finding)
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入口の step だけが run: を持ち、env: が入口の読む名前だけなら違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, hidden(t, opsWorkflow, "plan", cientry.OpsPlan))
			assert.Empty(t, hidden(t, opsWorkflow, "apply", cientry.OpsApply))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入口のほかの run: を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "      - name: Plan\n", "      - run: echo x\n      - name: Plan\n")
			assert.Contains(t, messages(hidden(t, src, "plan", cientry.OpsPlan)), "ops の job の run: は make ci-opsplan-<env> だけにしてください")
		})

		t.Run("入口の読まない名前を env: に置けば落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "          CI_OPS_MIGRATION: ${{ inputs.migration }}\n", "          CI_OPS_MIGRATION: ${{ inputs.migration }}\n          GITHUB_TOKEN: ${{ github.token }}\n")
			assert.Contains(t, messages(hidden(t, src, "plan", cientry.OpsPlan)), "この step の env: に置けるのは")
		})

		t.Run("入口の step の if: を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "        run: make ci-opsplan-stg RUNNER_MODE=host", "        if: always()\n        run: make ci-opsplan-stg RUNNER_MODE=host")
			assert.Contains(t, messages(hidden(t, src, "plan", cientry.OpsPlan)), "ops の入口の step に if:・continue-on-error:・shell:・working-directory: を置かないでください")
		})

		t.Run("job の env: と workflow の env: と MAKEFLAGS と GITHUB_ENV を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "permissions:\n  contents: read\njobs:", "env:\n  MAKEFLAGS: -n\npermissions:\n  contents: read\njobs:")
			src = replaced(t, src, "    environment: stg-ops-plan\n", "    environment: stg-ops-plan\n    env:\n      X: y\n")
			src = replaced(t, src, "          tools: go\n", "          tools: go\n      - uses: x/y@0000000000000000000000000000000000000000 # GITHUB_ENV\n")
			got := messages(hidden(t, src, "plan", cientry.OpsPlan))
			assert.Contains(t, got, "MAKEFLAGS と MAKEFILES を渡さないでください")
			assert.Contains(t, got, "defaults: と env: を置かないでください")
			assert.Contains(t, got, "ops の job に env: を置かないでください")
			assert.Contains(t, got, "GITHUB_PATH と GITHUB_ENV に書かないでください")
		})
	})
}

func Test_checkOpsApprove(t *testing.T) {
	t.Parallel()

	approve := func(t *testing.T, src string, envs environments) []lintreport.Finding {
		t.Helper()
		return checkOpsApprove("w.yaml", jobOf(t, src, "approve"), envs, opsInfo(src))
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("資格情報も CI の入口も持たない再確認の job は違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, approve(t, opsWorkflow, opsEnvs))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("id-token を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n    permissions:\n      contents: read\n",
				"    environment: stg-ops-approve\n    permissions:\n      contents: read\n      id-token: write\n")
			assert.Contains(t, messages(approve(t, src, opsEnvs)), "id-token を置かないでください")
		})

		t.Run("CI の入口を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "        run: echo \"$DIGEST\"", "        run: make ci-opsapply-stg RUNNER_MODE=host")
			assert.Contains(t, messages(approve(t, src, opsEnvs)), "CI の入口を走らせないでください")
		})

		t.Run("workflow_dispatch のほかの起動を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "on:\n  workflow_dispatch:\n", "on:\n  schedule:\n  workflow_dispatch:\n")
			assert.Contains(t, messages(approve(t, src, opsEnvs)), "起動は workflow_dispatch だけにしてください")
		})

		t.Run("宣言に無い environment を落とす", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(approve(t, opsWorkflow, environments{names: []string{"x"}})), "stg-ops-approve が environments.json にありません")
		})

		t.Run("contents: read のほかの権限を落とす", func(t *testing.T) {
			t.Parallel()
			for _, add := range []string{"actions: read", "actions: write", "pull-requests: write"} {
				src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n    permissions:\n      contents: read\n",
					"    environment: stg-ops-approve\n    permissions:\n      contents: read\n      "+add+"\n")
				assert.Contains(t, messages(approve(t, src, opsEnvs)), "permissions は contents: read だけにしてください（"+add+"）", add)
			}
		})

		for name, to := range map[string]string{"値の無い": "    permissions:\n", "空の": "    permissions: {}\n"} {
			t.Run(name+" permissions を落とす", func(t *testing.T) {
				t.Parallel()
				src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n    permissions:\n      contents: read\n",
					"    environment: stg-ops-approve\n"+to)
				assert.Contains(t, messages(approve(t, src, opsEnvs)), "job の permissions を contents: read の1行で書いてください")
			})
		}

		t.Run("job の permissions が無ければ落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n    permissions:\n      contents: read\n",
				"    environment: stg-ops-approve\n")
			assert.Contains(t, messages(approve(t, src, opsEnvs)), "job の permissions を contents: read の1行で書いてください")
		})
	})
}

func Test_checkOpsWorkflow(t *testing.T) {
	t.Parallel()

	jobsOf := func(src string) []lintreport.Finding {
		return checkOpsWorkflow("w.yaml", infoOf(src).jobs)
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("1つの env の ops の入口と再確認だけを持つ workflow は違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, jobsOf(opsWorkflow))
		})

		t.Run("ops の job を持たない workflow は見ない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, jobsOf(planWorkflow))
		})
	})

	t.Run("dev の workflow から全 ops job が消えれば不足する3役を各1件報告する", func(t *testing.T) {
		t.Parallel()
		const file = ".github/workflows/ops-migrate-dev.yaml"
		const form = "env dev の ops の workflow は plan・apply・verify の job をちょうど1つずつ持ち、approve の job を持たないでください。env dev はデプロイブランチの merge を承認とします（%s の job が 0 件）"
		src := strings.Join([]string{
			"on:",
			"  workflow_dispatch:",
			"jobs:",
			"  gate:",
			"    runs-on: ubuntu-24.04",
			"    steps:",
			"      - run: echo x",
			"",
		}, "\n")
		got := checkOpsWorkflow(file, infoOf(src).jobs)
		assert.Equal(t, []lintreport.Finding{
			{File: file, Line: 1, Message: fmt.Sprintf(form, "plan")},
			{File: file, Line: 1, Message: fmt.Sprintf(form, "apply")},
			{File: file, Line: 1, Message: fmt.Sprintf(form, "verify")},
		}, got)
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("別の env の ops の入口を混ぜれば落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "make ci-opsverify-stg", "make ci-opsverify-prd")
			assert.Contains(t, messages(jobsOf(src)), "1つの env の入口と再確認だけを持ってください（prd, stg）")
		})

		t.Run("別の env の再確認を混ぜれば落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n", "    environment: prd-ops-approve\n")
			assert.Contains(t, messages(jobsOf(src)), "（prd, stg）")
		})

		t.Run("ほかの種別の CI の入口を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "      - run: make -k infra-code-gate RUNNER_MODE=host", "      - run: make ci-unlock-stg-workload RUNNER_MODE=host")
			assert.Contains(t, messages(jobsOf(src)), "job gate: ops の job を持つ workflow に、ほかの種別の CI の入口を置かないでください")
		})

		removals := map[string]struct{ from, to, want string }{
			"plan の入口と id-token": {"      id-token: write\n    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          persist-credentials: false\n      - uses: ./.github/actions/setup-mise\n        with:\n          tools: go\n      - name: Plan\n        env:\n          CI_ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}\n          CI_OPS_MIGRATION: ${{ inputs.migration }}\n        run: make ci-opsplan-stg RUNNER_MODE=host\n",
				"    steps:\n      - run: echo x\n", "plan の job"},
			"verify の入口と id-token": {"      id-token: write\n    steps:\n      - name: Verify\n        env:\n          CI_OPS_LEDGER_KEY_ARN: ${{ secrets.OPS_LEDGER_KEY_ARN }}\n        run: make ci-opsverify-stg RUNNER_MODE=host\n",
				"    steps:\n      - run: echo x\n", "verify の job"},
			"apply の job":   {"  apply:\n", "  applyx:\n", ""},
			"approve の job": {"    environment: stg-ops-approve\n", "", "approve の job"},
		}
		for name, c := range removals {
			t.Run(name+"を取り除けば落とす", func(t *testing.T) {
				t.Parallel()
				src := replaced(t, opsWorkflow, c.from, c.to)
				if c.want == "" {
					src = strings.Replace(src, "make ci-opsapply-stg RUNNER_MODE=host", "echo x", 1)
					c.want = "apply の job"
				}
				assert.Contains(t, messages(jobsOf(src)), "ops の workflow は plan・approve・apply・verify の job をちょうど1つずつ持ってください（"+c.want+" が 0 件）")
			})
		}

		t.Run("同じ役割の job が2つなら落とす", func(t *testing.T) {
			t.Parallel()
			src := opsWorkflow + "  verify2:\n    needs: gate\n    runs-on: ubuntu-24.04\n    environment: stg-ops-verify\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - run: make ci-opsverify-stg RUNNER_MODE=host\n"
			assert.Contains(t, messages(jobsOf(src)), "（verify の job が 2 件）")
		})

		t.Run("ops-migrate-<env>.yaml から4つの役割の job がすべて消えれば落とす", func(t *testing.T) {
			t.Parallel()
			src, _, found := strings.Cut(opsWorkflow, "  plan:\n")
			require.True(t, found)
			got := messages(checkOpsWorkflow("ops-migrate-stg.yaml", infoOf(src).jobs))
			for _, role := range []string{"plan", "approve", "apply", "verify"} {
				assert.Contains(t, got, "（"+role+" の job が 0 件）", role)
			}
		})

		t.Run("ops-migrate-<env>.yaml の入口の env がファイルの名前の env と違えば落とす", func(t *testing.T) {
			t.Parallel()
			got := messages(checkOpsWorkflow("ops-migrate-prd.yaml", infoOf(opsWorkflow).jobs))
			assert.Contains(t, got, "ops-migrate-prd.yaml は env prd の入口と再確認だけを持ってください（stg）")
		})
	})
}

func Test_checkDeclaredEnvironment(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("environment を持たないか、宣言に在れば違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkDeclaredEnvironment("w.yaml", jobOf(t, opsWorkflow, "gate"), opsEnvs))
			assert.Empty(t, checkDeclaredEnvironment("w.yaml", jobOf(t, opsWorkflow, "approve"), opsEnvs))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("宣言に無い environment を落とす", func(t *testing.T) {
			t.Parallel()
			got := checkDeclaredEnvironment("w.yaml", jobOf(t, opsWorkflow, "approve"), environments{names: []string{"x"}})
			assert.Contains(t, messages(got), "job approve: environment stg-ops-approve が environments.json にありません")
		})

		t.Run("式の environment を落とす", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, opsWorkflow, "    environment: stg-ops-approve\n", "    environment: ${{ inputs.env }}\n")
			got := checkDeclaredEnvironment("w.yaml", jobOf(t, src, "approve"), opsEnvs)
			assert.Contains(t, messages(got), "environment を字面で宣言してください")
		})
	})
}

var mergeApprovedOpsEnvs = environments{
	names: []string{"dev-ops-plan", "dev-ops-apply", "dev-ops-verify"},
}

func withoutApproveJob(t *testing.T, src string) string {
	t.Helper()
	start := strings.Index(src, "  approve:\n")
	end := strings.Index(src, "  apply:\n")
	require.True(t, start >= 0 && end > start, "approve の job と apply の job の位置を読めません")
	return src[:start] + src[end:]
}

func mergeApprovedOpsWorkflow(t *testing.T) string {
	t.Helper()
	return strings.ReplaceAll(withoutApproveJob(t, opsWorkflow), "stg", "dev")
}

func Test_checkOpsRoleCounts(t *testing.T) {
	t.Parallel()

	all := map[string]int{cientry.OpsPlan: 1, opsApproveSuffix: 1, cientry.OpsApply: 1, cientry.OpsVerify: 1}
	without := func(key string) map[string]int {
		m := map[string]int{}
		for k, v := range all {
			if k != key {
				m[k] = v
			}
		}
		return m
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("承認者を持つ env は4つの役割の job をちょうど1つずつ持てば違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkOpsRoleCounts("w.yaml", "stg", all))
		})

		t.Run("デプロイブランチの merge を承認とする env は approve の job を持たなければ違反を出さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkOpsRoleCounts("w.yaml", "dev", without(opsApproveSuffix)))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		const approverForm = "ops の workflow は plan・approve・apply・verify の job をちょうど1つずつ持ってください（%s の job が %d 件）"
		const mergeForm = "env dev の ops の workflow は plan・apply・verify の job をちょうど1つずつ持ち、approve の job を持たないでください。env dev はデプロイブランチの merge を承認とします（%s の job が %d 件）"
		for name, c := range map[string]struct {
			env   string
			roles map[string]int
			want  []string
		}{
			"デプロイブランチの merge を承認とする env が approve の job を持てば落とす": {"dev", all, []string{fmt.Sprintf(mergeForm, "approve", 1)}},
			"承認者を持つ env が approve の job を持たなければ落とす":              {"prd", without(opsApproveSuffix), []string{fmt.Sprintf(approverForm, "approve", 0)}},
			"env が決まらない workflow は承認者を持つ env の形で数える":             {"", without(opsApproveSuffix), []string{fmt.Sprintf(approverForm, "approve", 0)}},
			"デプロイブランチの merge を承認とする env でも plan の job が無ければ落とす": {
				"dev", map[string]int{cientry.OpsApply: 1, cientry.OpsVerify: 1}, []string{fmt.Sprintf(mergeForm, "plan", 0)},
			},
			"デプロイブランチの merge を承認とする env の役割がすべて無ければ、不足する3役を各1件落とす": {
				"dev", map[string]int{}, []string{fmt.Sprintf(mergeForm, "plan", 0), fmt.Sprintf(mergeForm, "apply", 0), fmt.Sprintf(mergeForm, "verify", 0)},
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				want := make([]lintreport.Finding, 0, len(c.want))
				for _, m := range c.want {
					want = append(want, lintreport.Finding{File: "w.yaml", Line: 1, Message: m})
				}
				assert.Equal(t, want, checkOpsRoleCounts("w.yaml", c.env, c.roles))
			})
		}
	})
}

func Test_workflowEnv(t *testing.T) {
	t.Parallel()

	t.Run("ファイルの名前の env を優先する", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "dev", workflowEnv("dev", map[string]int{"stg": 1}))
	})
	t.Run("ファイルの名前が無ければ、1つに決まる入口の env を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "stg", workflowEnv("", map[string]int{"stg": 3}))
	})
	t.Run("入口の env が2つ以上か0件なら決めない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, workflowEnv("", map[string]int{"stg": 1, "prd": 1}))
		assert.Empty(t, workflowEnv("", map[string]int{}))
	})
}
