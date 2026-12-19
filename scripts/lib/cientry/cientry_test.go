package cientry

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var repoRoot = filepath.Join("..", "..", "..")

const nonEntryBlock = ".PHONY: ci-aws-credentials ## x\n" +
	"ci-aws-credentials: SHELL := /bin/bash\n" +
	"ci-aws-credentials:\n" +
	"\t@$(if $(CI_ENV),,$(error x))$(call TF_LOCAL,ci-credentials -env $(CI_ENV) -role $(CI_ROLE))\n"

// fixture は登録簿どおりの ci.mk の本文を組む。entries は {種別, env, root}。env を対象とする種別は3つ目を空にする。
// 登録簿に無い種別の role は plan にする。
func fixture(entries ...[3]string) string {
	var b strings.Builder
	var defined []string
	for _, e := range entries {
		if !slices.Contains(defined, e[0]) {
			defined = append(defined, e[0])
			b.WriteString("define CI_" + strings.ToUpper(e[0]) + "\n$(call CI_PREPARE,$(1),$(2)); x\nendef\n")
		}
	}
	b.WriteString(nonEntryBlock)
	for _, e := range entries {
		target, args := "ci-"+e[0]+"-"+e[1], e[1]
		if e[2] != "" {
			target, args = target+"-"+e[2], args+","+e[2]
		}
		role := "plan"
		if k, ok := Lookup(e[0]); ok {
			role = k.Role(Root(e[2]))
			if k.EnvOnly() {
				role = k.EnvRole
			}
		}
		b.WriteString(".PHONY: " + target + " ## [CI] x\n" +
			target + ": SHELL := /bin/bash\n" +
			target + ": TF_LOCAL_PROFILE := $(call CI_PROFILE," + e[1] + "," + role + ")\n" +
			target + ":\n" +
			"\t@$(call CI_" + strings.ToUpper(e[0]) + "," + args + ")\n")
	}
	return b.String()
}

// allEntries は登録簿のすべての種別の入口を組む。
func allEntries(env string) [][3]string {
	var out [][3]string
	for _, k := range Kinds() {
		if k.EnvOnly() {
			out = append(out, [3]string{k.Name, env, ""})
			continue
		}
		out = append(out, [3]string{k.Name, env, "identity"}, [3]string{k.Name, env, "workload"})
	}
	return out
}

func replaced(t *testing.T, s, old, repl string) string {
	t.Helper()
	require.Contains(t, s, old)
	return strings.Replace(s, old, repl, 1)
}

func TestKinds(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("登録簿の順に、種別ごとの属性を返す", func(t *testing.T) {
			t.Parallel()
			// ops-migrate の段は宣言で切り替える（docs/setup/ops-ledger.md）。段と identity root の一致は TestCheckOpsStage が見る。
			stage := opsStage(t)
			assert.Equal(t, []Kind{
				{Name: Plan, Terraform: true, Lock: LockSkip, Events: []string{EventPullRequest}, IdentityRole: "plan", WorkloadRole: "plan"},
				{Name: Apply, Terraform: true, Lock: LockRelease, Events: []string{EventPush, EventWorkflowDispatch}, IdentityRole: "apply-identity", WorkloadRole: "apply"},
				{Name: Unlock, Terraform: false, Lock: LockRemove, Events: []string{EventWorkflowDispatch}, IdentityRole: "unlock-identity", WorkloadRole: "unlock"},
				{Name: Hold, Terraform: true, Lock: LockKeep, Events: []string{EventWorkflowDispatch}, IdentityRole: "apply-identity", WorkloadRole: "apply"},
				{Name: Drift, Terraform: true, Lock: LockSkip, Events: []string{EventSchedule, EventWorkflowDispatch}, Daily: true, IdentityRole: "plan", WorkloadRole: "plan"},
				{Name: OpsPlan, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-plan", AssumeDeniedFrom: stage},
				{Name: OpsApply, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-apply", AssumeDeniedFrom: stage},
				{Name: OpsVerify, Terraform: false, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-verify", AssumeDeniedFrom: stage},
			}, Kinds())
		})

		t.Run("返り値を書き換えても次の呼び出しは変わらない", func(t *testing.T) {
			t.Parallel()
			got := Kinds()
			got[0].Name = "x"
			got[1].Events[0] = "x"
			again := Kinds()
			assert.Equal(t, Plan, again[0].Name)
			assert.Equal(t, EventPush, again[1].Events[0])
		})
	})
}

func TestRoot_Dir(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("identity は env の下の identity、workload は env の直下", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, "env/admin/identity", RootIdentity.Dir("admin"))
			assert.Equal(t, "env/admin", RootWorkload.Dir("admin"))
		})
	})
}

func TestLookup(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for _, name := range []string{Plan, Apply, Unlock, Hold, Drift, OpsPlan, OpsApply, OpsVerify} {
			t.Run(name+" を引ける", func(t *testing.T) {
				t.Parallel()
				k, ok := Lookup(name)
				require.True(t, ok)
				assert.Equal(t, name, k.Name)
			})
		}

		t.Run("返り値を書き換えても次の呼び出しは変わらない", func(t *testing.T) {
			t.Parallel()
			k, ok := Lookup(Apply)
			require.True(t, ok)
			k.Events[0] = "x"
			again, _ := Lookup(Apply)
			assert.Equal(t, EventPush, again.Events[0])
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, in := range map[string]string{"知らない種別": "revert", "空": "", "大文字": "PLAN"} {
			t.Run(name+"は引けない", func(t *testing.T) {
				t.Parallel()
				k, ok := Lookup(in)
				assert.False(t, ok)
				assert.Equal(t, Kind{}, k)
			})
		}
	})
}

func TestRoles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別の順に、対象の env を問わず role を重複なく返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"plan", "apply-identity", "apply", "unlock-identity", "unlock", "ops-plan", "ops-apply", "ops-verify"}, Roles())
		})
	})
}

func TestRolesFor(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("env を限る種別が無いので、どの env にも登録簿のすべての role を返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"plan", "apply-identity", "apply", "unlock-identity", "unlock", "ops-plan", "ops-apply", "ops-verify"}, RolesFor("admin"))
			assert.Equal(t, Roles(), RolesFor("dev"))
		})
	})
}

func Test_registry_rolesFor(t *testing.T) {
	t.Parallel()

	r := registry{
		{Name: "a", IdentityRole: "a-identity", WorkloadRole: "s"},
		{Name: "b", EnvRole: "b", Envs: []string{"x"}},
		{Name: "c", IdentityRole: "c-identity", WorkloadRole: "s"},
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("当たる種別の role を、種別の順に重複なく返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"a-identity", "s", "c-identity"}, r.rolesFor(func(k Kind) bool { return k.Name != "b" }))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("当たる種別が無ければ空を返す", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, r.rolesFor(func(Kind) bool { return false }))
		})
	})
}

func TestDeniedRoles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		// 段2（DeniedAlways）なら ops-migrate の role が末尾に入り、段1 なら入らない（段ごとの形は Test_registry_deniedRoles が見る）。
		ops := []string{}
		if opsStage(t) == DeniedAlways {
			ops = []string{"ops-plan", "ops-apply", "ops-verify"}
		}

		t.Run("pull_request で起動する plan の role を除き、env の role を登録簿の順で返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, append([]string{"apply-identity", "apply", "unlock-identity", "unlock"}, ops...), DeniedRoles("admin"))
		})

		t.Run("ops-migrate の role は、段2 なら記録を置く env でも拒否の対象に入り、段1 なら入らない", func(t *testing.T) {
			t.Parallel()
			for _, name := range []string{OpsPlan, OpsApply, OpsVerify} {
				k, ok := Lookup(name)
				require.True(t, ok)
				if k.AssumeDeniedFrom == DeniedAlways {
					assert.Contains(t, DeniedRoles(LedgerEnv), k.EnvRole)
				} else {
					assert.NotContains(t, DeniedRoles(LedgerEnv), k.EnvRole)
				}
			}
		})

		t.Run("pull_request で起動しない drift が plan の role を取っても、plan の role は拒否の対象に入らない", func(t *testing.T) {
			t.Parallel()
			k, ok := Lookup(Drift)
			require.True(t, ok)
			require.NotContains(t, k.Events, EventPullRequest)
			assert.NotContains(t, DeniedRoles("admin"), k.IdentityRole)
			assert.NotContains(t, DeniedRoles("admin"), k.WorkloadRole)
		})
	})
}

func TestOpsRoles(t *testing.T) {
	t.Parallel()

	t.Run("登録簿の ops-migrate の3種別の role を返し、ほかの種別の role を含めない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"ops-plan", "ops-apply", "ops-verify"}, OpsRoles())
		for _, role := range OpsRoles() {
			assert.Contains(t, RolesFor("dev"), role)
		}
	})
}

func TestOpsMergeApproved(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("dev だけが、デプロイブランチの merge を承認とする", func(t *testing.T) {
			t.Parallel()
			assert.True(t, OpsMergeApproved("dev"))
		})

		t.Run("承認者を持つ env と、名前の近い env は当たらない", func(t *testing.T) {
			t.Parallel()
			for _, env := range []string{"admin", "security", "log-archive", "stg", "prd", "", "Dev", "dev ", "dev-ops-apply", "develop"} {
				assert.False(t, OpsMergeApproved(env), env)
			}
		})
	})
}

func Test_registry_opsRoles(t *testing.T) {
	t.Parallel()

	t.Run("ops-migrate の種別の role だけを登録簿の順で返す", func(t *testing.T) {
		t.Parallel()
		r := registry{
			{Name: OpsVerify, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "v"},
			{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"},
			{Name: OpsPlan, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "p"},
		}
		assert.Equal(t, []string{"v", "p"}, r.opsRoles())
	})

	t.Run("ops-migrate の種別が無ければ空", func(t *testing.T) {
		t.Parallel()
		r := registry{{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"}}
		assert.Empty(t, r.opsRoles())
	})
}

func Test_registry_deniedRoles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("lock の扱いではなく起動のイベントで分け、pull_request の種別と共有する role も除く", func(t *testing.T) {
			t.Parallel()
			r := registry{
				{Name: "a", Lock: LockRelease, Events: []string{EventPullRequest}, IdentityRole: "a-identity", WorkloadRole: "s"},
				{Name: "b", Lock: LockSkip, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "s"},
				{Name: "c", Lock: LockKeep, Events: []string{EventWorkflowDispatch, EventPullRequest}, IdentityRole: "c-identity", WorkloadRole: "c"},
			}
			assert.Equal(t, []string{"b-identity"}, r.deniedRoles("x"))
		})

		t.Run("pull_request の種別が無ければ env のすべての role を返す", func(t *testing.T) {
			t.Parallel()
			r := registry{{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"}}
			assert.Equal(t, []string{"b-identity", "b"}, r.deniedRoles("x"))
		})

		t.Run("段2 から確かめる種別の role を除き、確かめる時点が常にの種別の role は含める", func(t *testing.T) {
			t.Parallel()
			r := registry{
				{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"},
				{Name: "e", Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "e", AssumeDeniedFrom: DeniedAfterStage2},
				{Name: "f", Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "f"},
			}
			assert.Equal(t, []string{"b-identity", "b", "f"}, r.deniedRoles("x"))
		})

		t.Run("ops-migrate の3種別は、段2 なら除き、常にへ切り替えれば role を登録簿の順で返す", func(t *testing.T) {
			t.Parallel()
			ops := func(from DenyStage) registry {
				return registry{
					{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"},
					{Name: OpsPlan, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-plan", AssumeDeniedFrom: from},
					{Name: OpsApply, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-apply", AssumeDeniedFrom: from},
					{Name: OpsVerify, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "ops-verify", AssumeDeniedFrom: from},
				}
			}
			assert.Equal(t, []string{"b-identity", "b"}, ops(DeniedAfterStage2).deniedRoles("x"))
			assert.Equal(t, []string{"b-identity", "b", "ops-plan", "ops-apply", "ops-verify"}, ops(DeniedAlways).deniedRoles("x"))
		})

		t.Run("env を対象としない種別の role を含めない", func(t *testing.T) {
			t.Parallel()
			r := registry{
				{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "b-identity", WorkloadRole: "b"},
				{Name: "u", Lock: LockSkip, Events: []string{EventSchedule}, EnvRole: "u", Envs: []string{"y"}},
			}
			assert.Equal(t, []string{"b-identity", "b"}, r.deniedRoles("x"))
			assert.Equal(t, []string{"b-identity", "b", "u"}, r.deniedRoles("y"))
		})

		t.Run("pull_request の種別が env を対象としなくても、その role を除く", func(t *testing.T) {
			t.Parallel()
			r := registry{
				{Name: "a", Lock: LockSkip, Events: []string{EventPullRequest}, IdentityRole: "s", WorkloadRole: "s", Envs: []string{"y"}},
				{Name: "b", Lock: LockRelease, Events: []string{EventPush}, IdentityRole: "s", WorkloadRole: "b"},
			}
			assert.Equal(t, []string{"b"}, r.deniedRoles("x"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("すべての種別が pull_request で起動すれば空を返す", func(t *testing.T) {
			t.Parallel()
			r := registry{{Name: "a", Lock: LockSkip, Events: []string{EventPullRequest}, IdentityRole: "a", WorkloadRole: "a"}}
			assert.Empty(t, r.deniedRoles("x"))
		})

		t.Run("env を対象とする種別が無ければ空を返す", func(t *testing.T) {
			t.Parallel()
			r := registry{{Name: "u", Lock: LockSkip, Events: []string{EventSchedule}, EnvRole: "u", Envs: []string{"y"}}}
			assert.Empty(t, r.deniedRoles("x"))
		})
	})
}

func Test_registry_roleEnvs(t *testing.T) {
	t.Parallel()

	r := registry{
		{Name: "a", IdentityRole: "s", WorkloadRole: "a"},
		{Name: "b", EnvRole: "u", Envs: []string{"y", "x"}},
		{Name: "c", EnvRole: "u", Envs: []string{"z", "x"}},
		{Name: "d", EnvRole: "s", Envs: []string{"y"}},
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("role を取る種別がすべて env を限れば、その和を登録簿の順で返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"y", "x", "z"}, r.roleEnvs("u"))
		})

		t.Run("role を取る種別のどれかが env を限らなければ nil を返す", func(t *testing.T) {
			t.Parallel()
			assert.Nil(t, r.roleEnvs("s"))
			assert.Nil(t, r.roleEnvs("a"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("role を取る種別が無ければ nil を返す", func(t *testing.T) {
			t.Parallel()
			assert.Nil(t, r.roleEnvs("none"))
		})
	})
}

func Test_registry_roles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("lock を取らない種別も env を限る種別も含め、種別の順に role を重複なく返す", func(t *testing.T) {
			t.Parallel()
			r := registry{
				{Name: "a", Lock: LockSkip, IdentityRole: "a", WorkloadRole: "a"},
				{Name: "b", Lock: LockRelease, IdentityRole: "b-identity", WorkloadRole: "b"},
				{Name: "c", Lock: LockKeep, IdentityRole: "b-identity", WorkloadRole: "c"},
				{Name: "d", Lock: LockSkip, EnvRole: "d", Envs: []string{"x"}},
			}
			assert.Equal(t, []string{"a", "b-identity", "b", "c", "d"}, r.roles())
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別が無ければ空を返す", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, registry{}.roles())
		})
	})
}

func TestKind_Role(t *testing.T) {
	t.Parallel()

	k := Kind{IdentityRole: "a-identity", WorkloadRole: "a"}
	for name, c := range map[string]struct {
		root Root
		want string
	}{
		"identity root は IdentityRole": {RootIdentity, "a-identity"},
		"workload root は WorkloadRole": {RootWorkload, "a"},
		"知らない root は空":                 {Root("other"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, k.Role(c.root))
		})
	}

	t.Run("env を対象とする種別は、どの root にも空", func(t *testing.T) {
		t.Parallel()
		e := Kind{EnvRole: "e"}
		assert.Empty(t, e.Role(RootIdentity))
		assert.Empty(t, e.Role(RootWorkload))
	})
}

func TestKind_EnvOnly(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("EnvRole を持てば真", func(t *testing.T) {
			t.Parallel()
			assert.True(t, Kind{EnvRole: "e"}.EnvOnly())
		})

		t.Run("登録簿の ops-migrate の種別だけが env を対象とする", func(t *testing.T) {
			t.Parallel()
			for _, k := range Kinds() {
				assert.Equal(t, slices.Contains([]string{OpsPlan, OpsApply, OpsVerify}, k.Name), k.EnvOnly(), k.Name)
			}
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("root の種類の role だけなら偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, Kind{IdentityRole: "a-identity", WorkloadRole: "a"}.EnvOnly())
		})

		t.Run("零値は偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, Kind{}.EnvOnly())
		})
	})
}

func TestKind_Targets(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		envs []string
		env  string
		want bool
	}{
		"env を限らなければ、どの env も対象":  {nil, "admin", true},
		"env を限らなければ、空の env も対象":  {nil, "", true},
		"限った env は対象":             {[]string{"stg", "dev"}, "dev", true},
		"限った env のほかは対象でない":       {[]string{"dev"}, "admin", false},
		"限った env の接頭辞は対象でない":      {[]string{"dev"}, "de", false},
		"env を限るとき、空の env は対象でない": {[]string{"dev"}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, Kind{Envs: c.envs}.Targets(c.env))
		})
	}
}

func TestKind_Roles(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		kind Kind
		want []string
	}{
		"identity、workload の順":        {Kind{IdentityRole: "a-identity", WorkloadRole: "a"}, []string{"a-identity", "a"}},
		"identity と workload が同じなら1つ": {Kind{IdentityRole: "plan", WorkloadRole: "plan"}, []string{"plan"}},
		"env を対象とすれば env の role だけ":   {Kind{EnvRole: "e"}, []string{"e"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.kind.Roles())
		})
	}
}

func TestKind_clone(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Events と Envs を複製する", func(t *testing.T) {
			t.Parallel()
			k := Kind{Name: "a", Events: []string{EventPush}, Envs: []string{"x"}}
			c := k.clone()
			c.Events[0], c.Envs[0] = "y", "y"
			assert.Equal(t, []string{EventPush}, k.Events)
			assert.Equal(t, []string{"x"}, k.Envs)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("nil の Events と Envs は nil のまま", func(t *testing.T) {
			t.Parallel()
			c := Kind{Name: "a"}.clone()
			assert.Nil(t, c.Events)
			assert.Nil(t, c.Envs)
		})
	})
}

func TestSplitEnvRoot(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for in, want := range map[string]struct {
			env  string
			root Root
		}{
			"admin-identity":       {"admin", RootIdentity},
			"log-archive-workload": {"log-archive", RootWorkload},
			"x-identity-workload":  {"x-identity", RootWorkload},
		} {
			t.Run(in+" を末尾の root で切る", func(t *testing.T) {
				t.Parallel()
				env, root, ok := SplitEnvRoot(in)
				require.True(t, ok)
				assert.Equal(t, want.env, env)
				assert.Equal(t, want.root, root)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for _, in := range []string{"-identity", "workload", "admin-other", ""} {
			t.Run(in+" は切れない", func(t *testing.T) {
				t.Parallel()
				env, root, ok := SplitEnvRoot(in)
				assert.False(t, ok)
				assert.Empty(t, env)
				assert.Empty(t, root)
			})
		}
	})
}

func TestMustPattern(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別の名前を prefix と suffix で挟む", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, `ci-(?:plan|apply)-`, MustPattern(`ci-`, `-`, Kind{Name: Plan}, Kind{Name: Apply}).String())
		})

		t.Run("区切りまで含めるので、種別を接頭辞に持つ別の名前に当たらない", func(t *testing.T) {
			t.Parallel()
			assert.False(t, MustPattern(`ci-`, `-`, Kind{Name: Plan}).MatchString("ci-planner-x"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別が無ければ panic する", func(t *testing.T) {
			t.Parallel()
			assert.Panics(t, func() { MustPattern(`ci-`, `-`) })
		})

		for name, k := range map[string]Kind{
			"零値の種別": {},
			"名前が正規表現の字を含む種別": {Name: "a.b"},
			"名前が2語の種別":       {Name: "force-unlock"},
			"名前が大文字の種別":      {Name: "Plan"},
		} {
			t.Run(name+"が1つでも混じれば panic する", func(t *testing.T) {
				t.Parallel()
				assert.Panics(t, func() { MustPattern(`ci-`, `-`, Kind{Name: Plan}, k) })
			})
		}
	})
}

func TestParse(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("登録簿のすべての種別の入口を、書かれた順で返す", func(t *testing.T) {
			t.Parallel()
			data := fixture(allEntries("t")...)
			got, err := Parse(data)
			require.NoError(t, err)
			require.Len(t, got, len(allEntries("t")))
			lines := strings.Split(data, "\n")
			for i, want := range allEntries("t") {
				k, _ := Lookup(want[0])
				target := "ci-" + want[0] + "-" + want[1]
				if want[2] != "" {
					target += "-" + want[2]
				}
				e := Entry{Target: target, Kind: k, Env: want[1], Line: slices.Index(lines, target+":") + 1}
				if k.EnvOnly() {
					e.Role = k.EnvRole
				} else {
					e.Root, e.Role = Root(want[2]), k.Role(Root(want[2]))
				}
				assert.Equal(t, e, got[i])
			}
		})

		t.Run("env を対象とする種別の入口は、root を持たず env の role を持つ", func(t *testing.T) {
			t.Parallel()
			got, err := Parse(fixture([3]string{OpsPlan, "dev", ""}))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "ci-opsplan-dev", got[0].Target)
			assert.Empty(t, got[0].Root)
			assert.Equal(t, "ops-plan", got[0].Role)
		})

		t.Run("drift の入口でないターゲット（ci-target-drift・ci-report-drift）を入口として読まない", func(t *testing.T) {
			t.Parallel()
			extra := ".PHONY: ci-target-drift ## x\nci-target-drift:\n\t@$(call TF_LOCAL,ci-drift-target -env $(CI_ENV))\n" +
				".PHONY: ci-report-drift ## x\nci-report-drift:\n\t@$(call TF_LOCAL,ci-drift-report)\n"
			got, err := Parse(fixture([3]string{Drift, "t", "identity"}) + extra)
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "ci-drift-t-identity", got[0].Target)
			assert.Equal(t, "plan", got[0].Role)
		})

		t.Run("ハイフンを含む env を読む", func(t *testing.T) {
			t.Parallel()
			got, err := Parse(fixture([3]string{Plan, "log-archive", "workload"}))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "log-archive", got[0].Env)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		base := fixture([3]string{Plan, "t", "identity"})
		both := fixture([3]string{Plan, "t", "identity"}, [3]string{Plan, "t", "workload"})
		const call = "\t@$(call CI_PLAN,t,identity)\n"
		const profile = "ci-plan-t-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,t,plan)\n"
		const phony = ".PHONY: ci-plan-t-identity ## [CI] x\n"
		for name, c := range map[string]struct {
			data   func(t *testing.T) string
			err    error
			reason string
		}{
			"入口が1件も無い":             {func(*testing.T) string { return nonEntryBlock }, ErrParse, "入口が 1 件もありません"},
			"ルール行の次の行が呼び出しでない":     {func(t *testing.T) string { return replaced(t, base, call, "\t@echo x\n") }, ErrParse, "の次の行が"},
			"ルール行がファイルの最終行":        {func(*testing.T) string { return "ci-plan-t-identity:" }, ErrParse, "の次の行が"},
			"呼び出しの種別がターゲットと違う":     {func(t *testing.T) string { return replaced(t, base, call, "\t@$(call CI_APPLY,t,identity)\n") }, ErrParse, "ci-apply-t-identity の入口です"},
			"呼び出しの env がターゲットと違う":  {func(t *testing.T) string { return replaced(t, base, call, "\t@$(call CI_PLAN,u,identity)\n") }, ErrParse, "ci-plan-u-identity の入口です"},
			"呼び出しの root がターゲットと違う": {func(t *testing.T) string { return replaced(t, base, call, "\t@$(call CI_PLAN,t,workload)\n") }, ErrParse, "ci-plan-t-workload の入口です"},
			"root の種別の3つ目の引数が identity / workload でない": {func(*testing.T) string {
				return "ci-plan-t-other:\n\t@$(call CI_PLAN,t,other)\n"
			}, ErrParse, "種別 plan の呼び出しの3つ目の引数は identity か workload です"},
			"3つ目の引数が英小文字の1語でない": {func(*testing.T) string {
				return "ci-plan-t-1uc:\n\t@$(call CI_PLAN,t,1uc)\n"
			}, ErrParse, "の次の行が"},
			"env の種別の呼び出しが3つ目の引数を持つ": {func(*testing.T) string {
				return "ci-opsplan-dev-identity:\n\t@$(call CI_OPSPLAN,dev,identity)\n"
			}, ErrParse, "種別 opsplan の呼び出しは 2つの引数（<env>）です"},
			"root の種別の呼び出しが3つ目の引数を持たない": {func(*testing.T) string {
				return "ci-plan-dev:\n\t@$(call CI_PLAN,dev)\n"
			}, ErrParse, "種別 plan の呼び出しは 3つの引数です"},
			"入口の env が予約した末尾で終わる": {func(*testing.T) string {
				return fixture([3]string{Plan, "dev-ops", "identity"})
			}, ErrParse, "env dev-ops は予約した末尾で終わります"},
			"入口の env が予約した語そのもの": {func(*testing.T) string {
				return fixture([3]string{OpsPlan, "ops", ""})
			}, ErrParse, "env ops は予約した末尾で終わります"},
			"種別が登録簿に無い": {func(*testing.T) string { return fixture([3]string{"import", "t", "identity"}) }, ErrKindUnknown, "ci-import-t-identity（種別 import）"},
			"種別の名前が1語でない": {func(*testing.T) string {
				return "ci-force-unlock-t-identity:\n\t@$(call CI_FORCE_UNLOCK,t,identity)\n"
			}, ErrParse, "種別は1語（[a-z]+）に限ります"},
			"入口が重複している":            {func(*testing.T) string { return base + "ci-plan-t-identity:\n" + call }, ErrParse, "ci-plan-t-identity が重複しています"},
			"未分類の ci- のルールがある":     {func(*testing.T) string { return base + "ci-other: x\n" }, ErrParse, "ci-other は入口でも"},
			"未分類の ci- の変数の行がある":    {func(*testing.T) string { return base + "ci-other: SHELL := /bin/bash\n" }, ErrParse, "ci-other は入口でも"},
			"コロンの無い ci- の行がある":     {func(*testing.T) string { return base + "ci-other\n" }, ErrParse, "ci- で始まる行を読めません"},
			"TF_LOCAL_PROFILE が無い": {func(t *testing.T) string { return replaced(t, base, profile, "") }, ErrParse, "TF_LOCAL_PROFILE の行が 0 行です"},
			"TF_LOCAL_PROFILE が2行": {func(t *testing.T) string { return replaced(t, base, profile, profile+profile) }, ErrParse, "TF_LOCAL_PROFILE の行が 2 行です"},
			"TF_LOCAL_PROFILE の形が違う": {func(t *testing.T) string {
				return replaced(t, base, profile, "ci-plan-t-identity: TF_LOCAL_PROFILE = t-plan\n")
			}, ErrParse, "TF_LOCAL_PROFILE は"},
			"入口でないターゲットが TF_LOCAL_PROFILE を持つ": {func(*testing.T) string {
				return base + "ci-aws-credentials: TF_LOCAL_PROFILE := $(call CI_PROFILE,t,plan)\n"
			}, ErrParse, "ci-aws-credentials の TF_LOCAL_PROFILE は"},
			"TF_LOCAL_PROFILE の env が入口と違う": {func(t *testing.T) string {
				return replaced(t, base, profile, "ci-plan-t-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,u,plan)\n")
			}, ErrParse, "env u が入口の env t と違います"},
			"TF_LOCAL_PROFILE の role が登録簿と違う": {func(t *testing.T) string {
				return replaced(t, base, profile, "ci-plan-t-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,t,apply)\n")
			}, ErrRole, "role apply（登録簿は plan）"},
			".PHONY が無い":            {func(t *testing.T) string { return replaced(t, base, phony, "") }, ErrParse, ".PHONY の行が 0 行です"},
			"未分類の .PHONY の ci- がある": {func(*testing.T) string { return base + ".PHONY: ci-x ## x\n" }, ErrParse, ".PHONY の ci-x は"},
			"種別の define が無い": {func(t *testing.T) string {
				return replaced(t, base, "define CI_PLAN\n", "define CI_OTHER\n")
			}, ErrParse, "define CI_PLAN が 0 個です"},
			"ルール行を経ない呼び出しの行がある": {func(*testing.T) string { return base + "x:\n" + call }, ErrParse, "呼び出しの行 2 件 / 読めた入口 1 件"},
			"本文が空": {func(*testing.T) string { return "" }, ErrParse, "入口が 1 件もありません"},
			"ルール行のコロンの後に空白がある": {func(t *testing.T) string {
				return replaced(t, both, "ci-plan-t-identity:\n", "ci-plan-t-identity: \n")
			}, ErrParse, "ci-plan-t-identity は入口でも"},
			"1行のルール行に入口が2つある": {func(t *testing.T) string {
				return replaced(t, both, "ci-plan-t-identity:\n", "ci-plan-t-identity ci-plan-t-workload:\n")
			}, ErrParse, "ci-plan-t-identity は入口でも"},
			"行末が CRLF": {func(*testing.T) string { return strings.ReplaceAll(base, "\n", "\r\n") }, ErrParse, "入口が 1 件もありません"},
			"入口の1つのルール行の行末が CRLF": {func(t *testing.T) string {
				return replaced(t, both, "ci-plan-t-identity:\n", "ci-plan-t-identity:\r\n")
			}, ErrParse, "ci-plan-t-identity は入口でも"},
			"呼び出しの行に @ が無い": {func(t *testing.T) string {
				return replaced(t, base, call, "\t$(call CI_PLAN,t,identity)\n")
			}, ErrParse, "の次の行が"},
			"呼び出しの引数のカンマの後に空白がある": {func(t *testing.T) string {
				return replaced(t, base, call, "\t@$(call CI_PLAN, t,identity)\n")
			}, ErrParse, "の次の行が"},
			"種別の define が2つある": {func(t *testing.T) string {
				return replaced(t, base, "define CI_PLAN\n", "define CI_PLAN\nendef\ndefine CI_PLAN\n")
			}, ErrParse, "define CI_PLAN が 2 個です"},
		} {
			t.Run(name+"なら弾く", func(t *testing.T) {
				t.Parallel()
				_, err := Parse(c.data(t))
				require.ErrorIs(t, err, c.err)
				assert.Contains(t, err.Error(), c.reason)
			})
		}
	})
}

func TestParseRepo(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, body string) string {
		t.Helper()
		repo := t.TempDir()
		path := filepath.Join(repo, filepath.FromSlash(Makefile))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return repo
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("リポジトリの ci.mk を読む", func(t *testing.T) {
			t.Parallel()
			got, err := ParseRepo(write(t, fixture([3]string{Apply, "t", "workload"})))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "ci-apply-t-workload", got[0].Target)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("リポジトリが無ければ弾く", func(t *testing.T) {
			t.Parallel()
			_, err := ParseRepo(filepath.Join(t.TempDir(), "missing"))
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("ci.mk が無ければ弾く", func(t *testing.T) {
			t.Parallel()
			_, err := ParseRepo(t.TempDir())
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("ci.mk が空なら弾く", func(t *testing.T) {
			t.Parallel()
			_, err := ParseRepo(write(t, ""))
			require.ErrorIs(t, err, ErrParse)
			assert.Contains(t, err.Error(), "入口が 1 件もありません")
		})

		t.Run("登録簿に無い種別のエラーをそのまま返す", func(t *testing.T) {
			t.Parallel()
			_, err := ParseRepo(write(t, fixture([3]string{"import", "t", "identity"})))
			require.ErrorIs(t, err, ErrKindUnknown)
			assert.Contains(t, err.Error(), Makefile)
		})
	})
}

func TestCheckDeclared(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("登録簿のすべての種別の入口があれば成功する", func(t *testing.T) {
			t.Parallel()
			entries, err := Parse(fixture(allEntries("t")...))
			require.NoError(t, err)
			assert.NoError(t, CheckDeclared(entries))
		})

		// 写しと正本のずれを検出する検査は、正本の実物を読んでよい（ADR-0702 決定17）。
		t.Run("写しと正本のずれ: 実物の ci.mk が登録簿のすべての種別の入口を持つ", func(t *testing.T) {
			t.Parallel()
			entries, err := ParseRepo(repoRoot)
			require.NoError(t, err)
			assert.NoError(t, CheckDeclared(entries))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入口の無い種別があれば、その種別を名指して弾く", func(t *testing.T) {
			t.Parallel()
			entries, err := Parse(fixture(slices.DeleteFunc(allEntries("t"), func(e [3]string) bool { return e[0] == Hold })...))
			require.NoError(t, err)
			err = CheckDeclared(entries)
			require.ErrorIs(t, err, ErrKindAbsent)
			assert.Contains(t, err.Error(), Hold)
			assert.NotContains(t, err.Error(), Plan)
		})

		t.Run("入口が無ければ弾く", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, CheckDeclared(nil), ErrKindAbsent)
		})
	})
}

func Test_newRegistry(t *testing.T) {
	t.Parallel()

	valid := func() Kind {
		return Kind{Name: "a", Lock: LockSkip, Events: []string{EventPullRequest}, IdentityRole: "a-identity", WorkloadRole: "a"}
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別を渡した順で持ち、Events を複製する", func(t *testing.T) {
			t.Parallel()
			b := valid()
			b.Name, b.IdentityRole, b.WorkloadRole = "b", "b-identity", "b"
			in := []Kind{valid(), b}
			r, err := newRegistry(in...)
			require.NoError(t, err)
			in[0].Events[0] = "x"
			assert.Equal(t, registry{valid(), b}, r)
		})

		t.Run("Terraform と Lock の組み合わせは突き合わせない", func(t *testing.T) {
			t.Parallel()
			k := valid()
			k.Terraform, k.Lock = false, LockSkip
			_, err := newRegistry(k)
			assert.NoError(t, err)
		})

		t.Run("schedule を起動のイベントに持てる", func(t *testing.T) {
			t.Parallel()
			k := valid()
			k.Events = []string{EventSchedule, EventWorkflowDispatch}
			_, err := newRegistry(k)
			assert.NoError(t, err)
		})

		t.Run("schedule を持つ種別は1日1回を要求できる", func(t *testing.T) {
			t.Parallel()
			k := valid()
			k.Events = []string{EventSchedule, EventWorkflowDispatch}
			k.Daily = true
			_, err := newRegistry(k)
			assert.NoError(t, err)
		})

		t.Run("種別をまたいで同じ role を持てる", func(t *testing.T) {
			t.Parallel()
			b := valid()
			b.Name = "b"
			_, err := newRegistry(valid(), b)
			assert.NoError(t, err)
		})

		t.Run("env の role と対象の env を持つ種別を持ち、Envs を複製する", func(t *testing.T) {
			t.Parallel()
			envs := []string{"stg", "dev"}
			u := Kind{Name: "u", Lock: LockSkip, Events: []string{EventSchedule}, EnvRole: "u", Envs: envs}
			r, err := newRegistry(valid(), u)
			require.NoError(t, err)
			envs[0] = "x"
			assert.Equal(t, []string{"stg", "dev"}, r[1].Envs)
		})

		t.Run("role の末尾が別の role と同じでも持てる", func(t *testing.T) {
			t.Parallel()
			e := Kind{Name: OpsPlan, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "x-a", AssumeDeniedFrom: DeniedAfterStage2}
			r, err := newRegistry(valid(), e)
			require.NoError(t, err)
			assert.Equal(t, []string{"a-identity", "a", "x-a"}, r.roles())
		})

		t.Run("root の種類の種別も対象の env を限れる", func(t *testing.T) {
			t.Parallel()
			k := valid()
			k.Envs = []string{"log-archive"}
			_, err := newRegistry(k)
			assert.NoError(t, err)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, mutate := range map[string]func(k *Kind){
			"名前が空":                               func(k *Kind) { k.Name = "" },
			"名前が大文字":                             func(k *Kind) { k.Name = "Plan" },
			"名前が2語":                              func(k *Kind) { k.Name = "force-unlock" },
			"lock の扱いが無い":                        func(k *Kind) { k.Lock = 0 },
			"lock の扱いが範囲の外":                      func(k *Kind) { k.Lock = LockRemove + 1 },
			"起動のイベントが無い":                         func(k *Kind) { k.Events = nil },
			"起動のイベントが重複する":                       func(k *Kind) { k.Events = []string{EventPush, EventPush} },
			"起動のイベントを知らない":                       func(k *Kind) { k.Events = []string{"merge_group"} },
			"1日1回を要求するのに schedule が無い":           func(k *Kind) { k.Events, k.Daily = []string{EventWorkflowDispatch}, true },
			"identity root の role が空":            func(k *Kind) { k.IdentityRole = "" },
			"workload root の role が空":            func(k *Kind) { k.WorkloadRole = "" },
			"role の形が違う":                         func(k *Kind) { k.WorkloadRole = "A_b" },
			"root の種類の role も env の role も無い":    func(k *Kind) { k.IdentityRole, k.WorkloadRole = "", "" },
			"対象の env の形が違う":                      func(k *Kind) { k.Envs = []string{"Dev"} },
			"対象の env が空文字":                       func(k *Kind) { k.Envs = []string{""} },
			"対象の env が重複する":                      func(k *Kind) { k.Envs = []string{"dev", "dev"} },
			"root の種類の role と env の role の両方を持つ": func(k *Kind) { k.EnvRole = "e" },
			"env の role の形が違う":                   func(k *Kind) { k.IdentityRole, k.WorkloadRole, k.EnvRole = "", "", "E_x" },
			"拒否を確かめ始める時点が範囲の外":                   func(k *Kind) { k.Events, k.AssumeDeniedFrom = []string{EventWorkflowDispatch}, DeniedAfterStage2+1 },
			"pull_request で起動する種別が段2 から確かめる":     func(k *Kind) { k.AssumeDeniedFrom = DeniedAfterStage2 },
		} {
			t.Run(name+"なら弾く", func(t *testing.T) {
				t.Parallel()
				k := valid()
				mutate(&k)
				_, err := newRegistry(k)
				require.ErrorIs(t, err, errRegistry)
			})
		}

		for _, name := range []string{"target", "aws", "assume"} {
			t.Run("入口でないターゲットが種別 "+name+" の入口の接頭辞で始まれば弾く", func(t *testing.T) {
				t.Parallel()
				k := valid()
				k.Name = name
				_, err := newRegistry(k)
				require.ErrorIs(t, err, errRegistry)
				assert.Contains(t, err.Error(), "入口の接頭辞")
			})
		}

		t.Run("種別が無ければ弾く", func(t *testing.T) {
			t.Parallel()
			_, err := newRegistry()
			require.ErrorIs(t, err, errRegistry)
		})

		t.Run("対象の env が予約した末尾で終われば、種別の順を問わず弾く", func(t *testing.T) {
			t.Parallel()
			e := Kind{Name: "e", Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "x-a"}
			for _, envs := range [][]string{{"x"}, {"dev-x"}} {
				k := valid()
				k.Envs = envs
				for _, kinds := range [][]Kind{{k, e}, {e, k}} {
					_, err := newRegistry(kinds...)
					require.ErrorIs(t, err, errRegistry)
					assert.Contains(t, err.Error(), "予約した末尾")
				}
			}
		})

		t.Run("ops-migrate の種別でも、pull_request で起動して段2 から確かめれば弾く", func(t *testing.T) {
			t.Parallel()
			k := Kind{Name: OpsPlan, Lock: LockSkip, Events: []string{EventPullRequest}, EnvRole: "ops-plan", AssumeDeniedFrom: DeniedAfterStage2}
			_, err := newRegistry(valid(), k)
			require.ErrorIs(t, err, errRegistry)
			assert.Contains(t, err.Error(), "pull_request で起動する種別の role は拒否を確かめない")
		})

		t.Run("ops-migrate でない種別が段2 から確かめれば弾く", func(t *testing.T) {
			t.Parallel()
			k := valid()
			k.Events, k.AssumeDeniedFrom = []string{EventWorkflowDispatch}, DeniedAfterStage2
			_, err := newRegistry(k)
			require.ErrorIs(t, err, errRegistry)
			assert.Contains(t, err.Error(), "ops-migrate の種別だけ")
		})

		t.Run("ops-migrate の role をほかの種別が持てば、種別の順を問わず弾く", func(t *testing.T) {
			t.Parallel()
			o := Kind{Name: OpsApply, Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "a"}
			for _, kinds := range [][]Kind{{valid(), o}, {o, valid()}} {
				_, err := newRegistry(kinds...)
				require.ErrorIs(t, err, errRegistry)
				assert.Contains(t, err.Error(), "ops-migrate の種別の role")
			}
		})

		t.Run("名前が重複すれば弾く", func(t *testing.T) {
			t.Parallel()
			_, err := newRegistry(valid(), valid())
			require.ErrorIs(t, err, errRegistry)
			assert.Contains(t, err.Error(), "重複")
		})
	})
}

func Test_registry_checkDeclared(t *testing.T) {
	t.Parallel()

	r := registry{{Name: "a"}, {Name: "b"}}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("すべての種別に入口があれば成功する", func(t *testing.T) {
			t.Parallel()
			assert.NoError(t, r.checkDeclared([]Entry{{Kind: Kind{Name: "b"}}, {Kind: Kind{Name: "a"}}}))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("欠けた種別を名指して弾く", func(t *testing.T) {
			t.Parallel()
			err := r.checkDeclared([]Entry{{Kind: Kind{Name: "a"}}})
			require.ErrorIs(t, err, ErrKindAbsent)
			assert.Contains(t, err.Error(), "b")
		})

		t.Run("入口が無ければ弾く", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, r.checkDeclared(nil), ErrKindAbsent)
		})

		t.Run("登録簿が空なら、入口の有無を問わず弾く", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, registry{}.checkDeclared(nil), errRegistry)
			require.ErrorIs(t, registry{}.checkDeclared([]Entry{{Kind: Kind{Name: "a"}}}), errRegistry)
		})
	})
}

func Test_registry_parseRules(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入口でないと名指したターゲットを除き、ルール行と呼び出しの行から入口を読む", func(t *testing.T) {
			t.Parallel()
			got, err := std.parseRules(strings.Split("ci-aws-credentials:\n\t@x\nci-unlock-t-workload:\n\t@$(call CI_UNLOCK,t,workload)\n", "\n"))
			require.NoError(t, err)
			unlock, _ := Lookup(Unlock)
			assert.Equal(t, []Entry{{Target: "ci-unlock-t-workload", Kind: unlock, Env: "t", Root: RootWorkload, Line: 3}}, got)
		})

		t.Run("env を対象とする種別の入口は root を持たない", func(t *testing.T) {
			t.Parallel()
			got, err := std.parseRules([]string{"ci-opsplan-dev:", "\t@$(call CI_OPSPLAN,dev)"})
			require.NoError(t, err)
			opsPlan, _ := Lookup(OpsPlan)
			assert.Equal(t, []Entry{{Target: "ci-opsplan-dev", Kind: opsPlan, Env: "dev", Line: 1}}, got)
		})

		t.Run("ルール行が無ければ空を返す", func(t *testing.T) {
			t.Parallel()
			got, err := std.parseRules([]string{"all:"})
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("呼び出しの無いルール行を弾く", func(t *testing.T) {
			t.Parallel()
			_, err := std.parseRules([]string{"ci-x:", "\t@echo"})
			require.ErrorIs(t, err, ErrParse)
		})

		t.Run("登録簿に無い種別を弾く", func(t *testing.T) {
			t.Parallel()
			_, err := std.parseRules([]string{"ci-import-t-identity:", "\t@$(call CI_IMPORT,t,identity)"})
			require.ErrorIs(t, err, ErrKindUnknown)
		})

		t.Run("root の種別に identity と workload のどちらでもない語を渡せば弾く", func(t *testing.T) {
			t.Parallel()
			_, err := std.parseRules([]string{"ci-plan-t-other:", "\t@$(call CI_PLAN,t,other)"})
			require.ErrorIs(t, err, ErrParse)
		})

		t.Run("種別が対象としない env の入口を弾き、対象とする env の入口は読む", func(t *testing.T) {
			t.Parallel()
			r, err := newRegistry(Kind{Name: "u", Lock: LockSkip, Events: []string{EventWorkflowDispatch}, EnvRole: "u", Envs: []string{"dev"}})
			require.NoError(t, err)
			got, err := r.parseRules([]string{"ci-u-dev:", "\t@$(call CI_U,dev)"})
			require.NoError(t, err)
			assert.Equal(t, []Entry{{Target: "ci-u-dev", Kind: r[0], Env: "dev", Line: 1}}, got)
			_, err = r.parseRules([]string{"ci-u-stg:", "\t@$(call CI_U,stg)"})
			require.ErrorIs(t, err, ErrEnv)
			assert.Contains(t, err.Error(), "ci-u-stg（種別 u が対象とする env は dev）")
		})
	})
}

func Test_checkTargets(t *testing.T) {
	t.Parallel()

	entries := func() []Entry {
		plan, _ := Lookup(Plan)
		return []Entry{{Target: "ci-plan-t-identity", Kind: plan, Env: "t", Root: RootIdentity, Line: 3}}
	}
	const phony = ".PHONY: ci-plan-t-identity ci-aws-credentials ## x"
	const profile = "ci-plan-t-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,t,plan)"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("1行の .PHONY に並んだターゲットを数え、TF_LOCAL_PROFILE の role を入口に埋める", func(t *testing.T) {
			t.Parallel()
			got := entries()
			require.NoError(t, checkTargets([]string{phony, profile, "ci-plan-t-identity:", "ci-aws-credentials: SHELL := /bin/bash"}, got))
			assert.Equal(t, "plan", got[0].Role)
		})

		t.Run(".PHONY の ci- で始まらないターゲットは数えない", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, checkTargets([]string{".PHONY: ci-plan-t-identity ci-aws-credentials plan-t-identity ## x", profile, "ci-plan-t-identity:", "ci-aws-credentials: SHELL := /bin/bash"}, entries()))
		})

		t.Run("env の入口には env の role を埋める", func(t *testing.T) {
			t.Parallel()
			opsPlan, _ := Lookup(OpsPlan)
			got := []Entry{{Target: "ci-opsplan-dev", Kind: opsPlan, Env: "dev", Line: 2}}
			require.NoError(t, checkTargets([]string{".PHONY: ci-opsplan-dev ## x", "ci-opsplan-dev: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,ops-plan)"}, got))
			assert.Equal(t, "ops-plan", got[0].Role)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run(".PHONY に無い ci- のルール行は、ルール行として弾く", func(t *testing.T) {
			t.Parallel()
			err := checkTargets([]string{phony, profile, "ci-plan-t-identity:", "ci-zzz-t-identity:"}, entries())
			require.ErrorIs(t, err, ErrParse)
			assert.Contains(t, err.Error(), "4 行目: ci-zzz-t-identity は入口でも")
			assert.NotContains(t, err.Error(), ".PHONY の")
		})

		t.Run(".PHONY が2行なら弾く", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, checkTargets([]string{phony, phony, profile}, entries()), ErrParse)
		})

		t.Run("role が登録簿と違えば弾く", func(t *testing.T) {
			t.Parallel()
			err := checkTargets([]string{phony, "ci-plan-t-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,t,unlock)"}, entries())
			require.ErrorIs(t, err, ErrRole)
		})

		t.Run("env の入口が root の種類の role を名指せば弾く", func(t *testing.T) {
			t.Parallel()
			opsPlan, _ := Lookup(OpsPlan)
			got := []Entry{{Target: "ci-opsplan-dev", Kind: opsPlan, Env: "dev", Line: 2}}
			err := checkTargets([]string{".PHONY: ci-opsplan-dev ## x", "ci-opsplan-dev: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,plan)"}, got)
			require.ErrorIs(t, err, ErrRole)
			assert.Contains(t, err.Error(), "登録簿は ops-plan")
		})
	})
}

func Test_checkDefines(t *testing.T) {
	t.Parallel()

	plan, _ := Lookup(Plan)
	entries := []Entry{{Target: "ci-plan-t-identity", Kind: plan}}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("種別の define が1つなら成功する", func(t *testing.T) {
			t.Parallel()
			assert.NoError(t, checkDefines([]string{"define CI_PREPARE", "define CI_PLAN", "endef"}, entries))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, lines := range map[string][]string{
			"define が無い":   {"define CI_PREPARE"},
			"define が2つ在る": {"define CI_PLAN", "define CI_PLAN"},
		} {
			t.Run(name+"なら弾く", func(t *testing.T) {
				t.Parallel()
				require.ErrorIs(t, checkDefines(lines, entries), ErrParse)
			})
		}
	})
}

func TestValidEnv(t *testing.T) {
	t.Parallel()

	for env, want := range map[string]bool{
		"admin":         true,
		"log-archive":   true,
		"a1-b2-c3":      true,
		"":              false,
		"-x":            false,
		"x-":            false,
		"x--y":          false,
		"Log-archive":   false,
		"log_archive":   false,
		"log-archive\n": false,
	} {
		t.Run(fmt.Sprintf("%q は %v", env, want), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, ValidEnv(env))
		})
	}
}

func TestReservedEnv(t *testing.T) {
	t.Parallel()

	for env, want := range map[string]bool{
		"ops":     true,
		"dev-ops": true,
		"dev":     false,
		"ops-dev": false,
		"devops":  false,
		"stg":     false,
		"opsx":    false,
		"x-ops-y": false,
		"":        false,
		"a-b-ops": true,
	} {
		t.Run(fmt.Sprintf("%q は %v", env, want), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, ReservedEnv(env))
		})
	}
}

func Test_registry_reservedEnv(t *testing.T) {
	t.Parallel()

	r := registry{
		{Name: "a", IdentityRole: "p", WorkloadRole: "p"},
		{Name: "b", EnvRole: "x-p"},
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("予約した語そのものか、その語で終わる env を真にする", func(t *testing.T) {
			t.Parallel()
			assert.True(t, r.reservedEnv("x"))
			assert.True(t, r.reservedEnv("dev-x"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("語の途中や前に当たるだけなら偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, r.reservedEnv("devx"))
			assert.False(t, r.reservedEnv("x-dev"))
		})

		t.Run("末尾の重なる role が無ければ、どの env も偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, registry{{Name: "a", IdentityRole: "p", WorkloadRole: "q"}}.reservedEnv("p"))
		})
	})
}

func Test_reservedEnvWords(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("末尾が別の role と同じ role の、その前の部分を重複なく返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"ops"}, reservedEnvWords([]string{"plan", "apply", "ops-plan", "ops-apply"}))
		})

		t.Run("複数の語の前の部分も返す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, []string{"a-b"}, reservedEnvWords([]string{"c", "a-b-c"}))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("語の途中で重なるだけなら返さない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, reservedEnvWords([]string{"plan", "xplan", "apply-identity", "identity-x"}))
		})

		t.Run("role が無ければ空", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, reservedEnvWords(nil))
		})
	})
}

func TestSplitEnvironment(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		in   string
		env  string
		role string
		ok   bool
	}{
		"長い role を先に当てる":                {"dev-ops-plan", "dev", "ops-plan", true},
		"ops の role の無い接尾辞は短い role で切る": {"dev-plan", "dev", "plan", true},
		"ハイフンを含む env と role":            {"log-archive-apply-identity", "log-archive", "apply-identity", true},
		"identity root の role":          {"stg-unlock-identity", "stg", "unlock-identity", true},
		"env が予約した末尾で終われば偽":             {"dev-ops-unlock", "", "", false},
		"env が空なら偽":                     {"ops-plan", "", "", false},
		"どの role にも当たらなければ偽":            {"dev-other", "", "", false},
		"role だけで env が無ければ偽":           {"-plan", "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, role, ok := SplitEnvironment(c.in)
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.env, env)
			assert.Equal(t, c.role, role)
		})
	}
}

func Test_registry_splitEnvironment(t *testing.T) {
	t.Parallel()

	r := registry{
		{Name: "a", IdentityRole: "p", WorkloadRole: "p"},
		{Name: "b", EnvRole: "x-p"},
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("登録簿の順によらず長い role を先に当てる", func(t *testing.T) {
			t.Parallel()
			for _, reg := range []registry{r, {r[1], r[0]}} {
				env, role, ok := reg.splitEnvironment("e-x-p")
				require.True(t, ok)
				assert.Equal(t, "e", env)
				assert.Equal(t, "x-p", role)
			}
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("長い role で切った env が空なら、短い role で読み直さない", func(t *testing.T) {
			t.Parallel()
			_, _, ok := r.splitEnvironment("x-p")
			assert.False(t, ok)
		})
	})
}

// opsStage は、実物の登録簿の ops-migrate の3つの種別が共有する段を返す。3つが揃わないか、段の値でなければ落とす。
func opsStage(t *testing.T) DenyStage {
	t.Helper()

	var stages []DenyStage

	for _, name := range []string{OpsPlan, OpsApply, OpsVerify} {
		k, ok := Lookup(name)
		require.True(t, ok)
		stages = append(stages, k.AssumeDeniedFrom)
	}

	require.Contains(t, []DenyStage{DeniedAlways, DeniedAfterStage2}, stages[0])
	require.Equal(t, []DenyStage{stages[0], stages[0], stages[0]}, stages)

	return stages[0]
}
