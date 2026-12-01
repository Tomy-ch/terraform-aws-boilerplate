package bootstrapclose

import (
	"testing"
	"testing/fstest"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/checksdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
)

var decl = Decl{ManagementEnv: "admin", Usecases: []string{"deployment-identity", "state-backend"}}

const removedSB = `removed {
  from = module.state_backend_log_archive

  lifecycle {
    destroy = false
  }
}
`

const removedDI = `removed {
  from = module.deployment_identity_log_archive

  lifecycle {
    destroy = false
  }
}
`

func repo(body string) fstest.MapFS {
	return fstest.MapFS{
		"env/admin/identity/main.tf":       {Data: []byte(body)},
		"env/admin/identity/providers.tf":  {Data: []byte("provider \"aws\" {}\n")},
		"env/log-archive/identity/main.tf": {Data: []byte("module \"state_backend\" {}\n")},
		"env/security/identity/main.tf":    {Data: []byte("module \"state_backend\" {}\n")},
	}
}

func block(t *testing.T, src string) *hclsyntax.Block {
	t.Helper()
	f, diags := hclsyntax.ParseConfig([]byte(src), "x.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())
	body, ok := f.Body.(*hclsyntax.Body)
	require.True(t, ok)
	require.Len(t, body.Blocks, 1)

	return body.Blocks[0]
}

func TestParseDecl(t *testing.T) {
	t.Parallel()

	t.Run("bootstrap のユースケースだけを名前の順に読む", func(t *testing.T) {
		t.Parallel()
		d, err := ParseDecl([]byte(`{"root_decl": {"management_env": "admin", "usecases": {"state-backend": "bootstrap", "organization-baseline": "control", "deployment-identity": "bootstrap"}}}`))
		require.NoError(t, err)
		assert.Equal(t, decl, d)
	})

	for name, raw := range map[string]string{
		"JSON として読めない":            `{"root_decl":`,
		"management_env が無い":      `{"root_decl": {"usecases": {"state-backend": "bootstrap"}}}`,
		"bootstrap のユースケースが無い":    `{"root_decl": {"management_env": "admin", "usecases": {"organization-baseline": "control"}}}`,
		"management_env の形が誤っている": `{"root_decl": {"management_env": "Admin", "usecases": {"state-backend": "bootstrap"}}}`,
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			_, err := ParseDecl([]byte(raw))
			require.ErrorIs(t, err, ErrInput)
		})
	}
}

func TestTarget_MemberModule(t *testing.T) {
	t.Parallel()

	t.Run("メンバーの identity root の module の名前はユースケースの _ 形", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "module.state_backend", Target{Usecase: "state-backend"}.MemberModule())
	})
}

func Test_snake(t *testing.T) {
	t.Parallel()

	t.Run("ハイフンを下線にする", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "log_archive", snake("log-archive"))
	})
}

func TestRead(t *testing.T) {
	t.Parallel()

	t.Run("手放す module ごとに env とユースケースを読む", func(t *testing.T) {
		t.Parallel()
		got, files, err := Read(repo(removedSB+"\n"+removedDI), decl)
		require.NoError(t, err)
		assert.Equal(t, 2, files)
		assert.Equal(t, []Target{
			{From: "module.state_backend_log_archive", File: "env/admin/identity/main.tf", Env: "log-archive", Usecase: "state-backend"},
			{From: "module.deployment_identity_log_archive", File: "env/admin/identity/main.tf", Env: "log-archive", Usecase: "deployment-identity"},
		}, got)
	})

	t.Run("removed block が無ければ対象なしで、読んだファイルの数を返す", func(t *testing.T) {
		t.Parallel()
		got, files, err := Read(repo("module \"x\" {}\n"), decl)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Equal(t, 2, files)
	})

	t.Run("管理アカウントの identity root に .tf が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		fsys := fstest.MapFS{
			"env/admin/identity/README.md":     {Data: []byte("x")},
			"env/log-archive/identity/main.tf": {Data: []byte("")},
		}
		_, _, err := Read(fsys, decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("管理アカウントの identity root が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, _, err := Read(fstest.MapFS{"env/log-archive/identity/main.tf": {Data: []byte("")}}, decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run(".tf.json があれば読めない", func(t *testing.T) {
		t.Parallel()
		fsys := repo("")
		fsys["env/admin/identity/removed.tf.json"] = &fstest.MapFile{Data: []byte(`{"removed": []}`)}
		_, _, err := Read(fsys, decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("HCL として読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, _, err := Read(repo("removed {\n"), decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("identity root を持たない env を手放す removed block は読めない", func(t *testing.T) {
		t.Parallel()
		_, _, err := Read(repo(`removed {
  from = module.state_backend_dev
  lifecycle {
    destroy = false
  }
}
`), decl)
		require.ErrorIs(t, err, ErrInput)
	})
}

func Test_memberEnvs(t *testing.T) {
	t.Parallel()

	t.Run("identity root に .tf を持つ管理アカウントでない env", func(t *testing.T) {
		t.Parallel()
		fsys := repo("")
		fsys["env/dev/identity/README.md"] = &fstest.MapFile{Data: []byte("x")}
		fsys["env/security/identity/providers.tf"] = &fstest.MapFile{Data: []byte("")}
		got, err := memberEnvs(fsys, "admin")
		require.NoError(t, err)
		assert.Equal(t, []string{"log-archive", "security"}, got)
	})
}

func Test_readFile(t *testing.T) {
	t.Parallel()

	t.Run("行頭でない removed は数えない", func(t *testing.T) {
		t.Parallel()
		got, err := readFile(repo("# removed {\n"+removedSB), "env/admin/identity/main.tf", decl, []string{"log-archive"})
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})

	t.Run("解析した数が行頭の removed { の数と違えば読めない", func(t *testing.T) {
		t.Parallel()
		body := "locals {\n  x = <<EOT\nremoved {\nEOT\n}\n" + removedSB
		_, err := readFile(repo(body), "env/admin/identity/main.tf", decl, []string{"log-archive"})
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("ファイルが無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := readFile(repo(""), "env/admin/identity/absent.tf", decl, []string{"log-archive"})
		require.ErrorIs(t, err, ErrInput)
	})
}

func Test_target(t *testing.T) {
	t.Parallel()

	envs := []string{"log-archive", "security"}

	t.Run("module 1つを destroy = false で手放す", func(t *testing.T) {
		t.Parallel()
		got, err := target(block(t, removedSB), "f.tf", decl, envs)
		require.NoError(t, err)
		assert.Equal(t, Target{From: "module.state_backend_log_archive", File: "f.tf", Env: "log-archive", Usecase: "state-backend"}, got)
	})

	for name, src := range map[string]string{
		"from が無い":                   "removed {\n  lifecycle {\n    destroy = false\n  }\n}\n",
		"from が module の下の resource": "removed {\n  from = module.state_backend_security.module.s3.aws_s3_bucket.this\n  lifecycle {\n    destroy = false\n  }\n}\n",
		"from が添字付きの module":         "removed {\n  from = module.state_backend_security[\"a\"]\n  lifecycle {\n    destroy = false\n  }\n}\n",
		"from が resource":            "removed {\n  from = aws_iam_role.x\n  lifecycle {\n    destroy = false\n  }\n}\n",
		"from が規約の外の module の名前":     "removed {\n  from = module.sb_security\n  lifecycle {\n    destroy = false\n  }\n}\n",
		"lifecycle が無い":              "removed {\n  from = module.state_backend_security\n}\n",
		"destroy が無い":                "removed {\n  from = module.state_backend_security\n  lifecycle {\n  }\n}\n",
		"destroy が true":             "removed {\n  from = module.state_backend_security\n  lifecycle {\n    destroy = true\n  }\n}\n",
		"destroy が式":                 "removed {\n  from = module.state_backend_security\n  lifecycle {\n    destroy = var.x\n  }\n}\n",
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			_, err := target(block(t, src), "f.tf", decl, envs)
			require.ErrorIs(t, err, ErrInput)
		})
	}
}

func Test_resolve(t *testing.T) {
	t.Parallel()

	usecases := []string{"deployment-identity", "state-backend"}
	envs := []string{"log-archive", "security"}

	t.Run("ユースケースと env の _ 形に分ける", func(t *testing.T) {
		t.Parallel()
		got, ok := resolve("deployment_identity_log_archive", usecases, envs)
		require.True(t, ok)
		assert.Equal(t, Target{Env: "log-archive", Usecase: "deployment-identity"}, got)
	})

	for name, in := range map[string]string{
		"知らない env":       "state_backend_dev",
		"知らないユースケース":     "organization_baseline_security",
		"env が無い":        "state_backend",
		"ユースケースの名前の途中まで": "state_security",
	} {
		t.Run(name+"なら解けない", func(t *testing.T) {
			t.Parallel()
			_, ok := resolve(in, usecases, envs)
			assert.False(t, ok)
		})
	}
}

func Test_destroyFalse(t *testing.T) {
	t.Parallel()

	t.Run("destroy = false なら真", func(t *testing.T) {
		t.Parallel()
		assert.True(t, destroyFalse(block(t, removedSB)))
	})

	t.Run("destroy が文字列なら偽", func(t *testing.T) {
		t.Parallel()
		assert.False(t, destroyFalse(block(t, "removed {\n  lifecycle {\n    destroy = \"false\"\n  }\n}\n")))
	})
}

func TestForEnv(t *testing.T) {
	t.Parallel()

	t.Run("env の Target だけを残す", func(t *testing.T) {
		t.Parallel()
		in := []Target{{Env: "security"}, {Env: "log-archive"}, {Env: "security", Usecase: "state-backend"}}
		assert.Equal(t, []Target{{Env: "security"}, {Env: "security", Usecase: "state-backend"}}, ForEnv(in, "security"))
		assert.Len(t, in, 3)
	})
}

func TestCheckMember(t *testing.T) {
	t.Parallel()

	targets := []Target{
		{From: "module.state_backend_log_archive", Env: "log-archive", Usecase: "state-backend"},
		{From: "module.deployment_identity_log_archive", Env: "log-archive", Usecase: "deployment-identity"},
	}
	held := `{"resource_changes": [
		{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}},
		{"address": "module.deployment_identity.aws_iam_role.this[\"plan\"]", "mode": "managed", "change": {"actions": ["no-op"]}},
		{"address": "data.aws_caller_identity.current", "mode": "data", "change": {"actions": ["read"]}}
	]}`

	t.Run("変更なしで取り込んだ module を持てば通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMember([]byte(held), false, "log-archive", targets)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"module.state_backend_log_archive → log-archive の module.state_backend（変更の無い resource 1 件）",
			"module.deployment_identity_log_archive → log-archive の module.deployment_identity（変更の無い resource 1 件）",
		}, lines)
	})

	t.Run("その env を手放す removed block が無ければ plan を読まずに対象なし", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMember([]byte("x"), true, "security", targets)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("終了コードが変更ありを示せば落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMember([]byte(held), true, "log-archive", targets)
		require.ErrorIs(t, err, ErrOrder)
		assert.Contains(t, err.Error(), "変更なしではありません")
	})

	t.Run("変わる resource があれば落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"resource_changes": [
			{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}},
			{"address": "module.deployment_identity.aws_iam_role.this[\"plan\"]", "mode": "managed", "change": {"actions": ["create"]}}
		]}`
		_, err := CheckMember([]byte(plan), false, "log-archive", targets)
		require.ErrorIs(t, err, ErrOrder)
		assert.Contains(t, err.Error(), "変わる resource 1 件")
	})

	t.Run("取り込んだ module の resource が無ければ落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"resource_changes": [
			{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}}
		]}`
		lines, err := CheckMember([]byte(plan), false, "log-archive", targets)
		require.ErrorIs(t, err, ErrOrder)
		assert.Contains(t, err.Error(), "module.deployment_identity の resource を持ちません")
		assert.Contains(t, lines[1], "変更の無い resource 0 件")
	})

	t.Run("名前の接頭辞だけが同じ module は取り込んだ module に数えない", func(t *testing.T) {
		t.Parallel()
		plan := `{"resource_changes": [
			{"address": "module.state_backend_extra.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}},
			{"address": "module.deployment_identity.aws_iam_role.this", "mode": "managed", "change": {"actions": ["no-op"]}}
		]}`
		_, err := CheckMember([]byte(plan), false, "log-archive", targets)
		require.ErrorIs(t, err, ErrOrder)
	})

	for name, plan := range map[string]string{
		"JSON として読めない":         `{`,
		"resource_changes が無い": `{"format_version": "1.2"}`,
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			_, err := CheckMember([]byte(plan), false, "log-archive", targets)
			require.ErrorIs(t, err, ErrInput)
		})
	}
}

func TestCheckManagement(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	planCheck := func(env string, required *bool, paths, bases []string) checksdecl.Check {
		return checksdecl.Check{Name: "terraform-plan-" + env, PlanEnv: env, Required: required, Paths: paths, Bases: bases}
	}
	entries := []cientry.Entry{{Kind: cientry.Kind{Name: cientry.Plan}, Env: "log-archive", Root: cientry.RootIdentity}}
	targets := []Target{
		{From: "module.state_backend_log_archive", File: "env/admin/identity/main.tf", Env: "log-archive", Usecase: "state-backend"},
		{From: "module.deployment_identity_log_archive", File: "env/admin/identity/main.tf", Env: "log-archive", Usecase: "deployment-identity"},
	}

	t.Run("メンバーの plan が gate に数えられれば env ごとに1行で通る", func(t *testing.T) {
		t.Parallel()
		checks := checksdecl.Decl{Checks: []checksdecl.Check{planCheck("log-archive", &yes, []string{"env/**"}, []string{checksdecl.BaseLine})}}
		lines, err := CheckManagement(targets, checks, entries)
		require.NoError(t, err)
		assert.Equal(t, []string{"log-archive のメンバーの plan は検査 terraform-plan-log-archive で gate に数えられます"}, lines)
	})

	t.Run("Target が無ければ対象なし", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckManagement(nil, checksdecl.Decl{}, nil)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	for name, c := range map[string]struct {
		checks  []checksdecl.Check
		entries []cientry.Entry
	}{
		"plan_env の検査が無い":               {nil, entries},
		"検査が required でない":              {[]checksdecl.Check{planCheck("log-archive", &no, []string{"env/**"}, nil)}, entries},
		"検査がリリース線で走らない":                 {[]checksdecl.Check{planCheck("log-archive", &yes, []string{"env/**"}, []string{checksdecl.BaseDeploy})}, entries},
		"検査が removed block のファイルで起動しない": {[]checksdecl.Check{planCheck("log-archive", &yes, []string{"env/log-archive/**"}, nil)}, entries},
		"ci.mk に plan の入口が無い":           {[]checksdecl.Check{planCheck("log-archive", &yes, []string{"env/**"}, nil)}, []cientry.Entry{{Kind: cientry.Kind{Name: cientry.Apply}, Env: "log-archive", Root: cientry.RootIdentity}}},
	} {
		t.Run(name+"なら落ちる", func(t *testing.T) {
			t.Parallel()
			_, err := CheckManagement(targets, checksdecl.Decl{Checks: c.checks}, c.entries)
			require.ErrorIs(t, err, ErrUncounted)
			assert.Contains(t, err.Error(), "log-archive")
		})
	}
}

func Test_counted(t *testing.T) {
	t.Parallel()

	yes := true

	t.Run("bases が無い検査はリリース線でも走る", func(t *testing.T) {
		t.Parallel()
		checks := checksdecl.Decl{Checks: []checksdecl.Check{{Name: "p", PlanEnv: "security", Required: &yes, Paths: []string{"env/**"}}}}
		name, ok := counted(checks, Target{Env: "security", File: "env/admin/identity/main.tf"})
		require.True(t, ok)
		assert.Equal(t, "p", name)
	})
}

func Test_hasPlanEntry(t *testing.T) {
	t.Parallel()

	t.Run("workload root の plan の入口は数えない", func(t *testing.T) {
		t.Parallel()
		entries := []cientry.Entry{{Kind: cientry.Kind{Name: cientry.Plan}, Env: "security", Root: cientry.RootWorkload}}
		assert.False(t, hasPlanEntry(entries, "security"))
	})
}
