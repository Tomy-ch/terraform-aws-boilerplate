package bootstrapclose

import (
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prior は、prior_state に addresses を持つ plan の JSON。changes は resource_changes の操作の並び。
func prior(addresses []string, changes ...string) []byte {
	res := make([]string, 0, len(addresses))
	for _, a := range addresses {
		res = append(res, `{"address": `+strconv.Quote(a)+`, "mode": "managed"}`)
	}
	rc := make([]string, 0, len(changes))
	for _, c := range changes {
		rc = append(rc, `{"address": "x.y", "mode": "managed", "change": {"actions": `+c+`}}`)
	}
	state := ""
	if addresses != nil {
		state = `"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [` + strings.Join(res, ",") + `]}]}}},`
	}

	return []byte(`{` + state + `"resource_changes": [` + strings.Join(rc, ",") + `]}`)
}

const importsSandbox = `import {
  to = module.state_backend.module.s3.aws_s3_bucket.this
  id = "b"
}

import {
  for_each = local.names
  to       = module.deployment_identity.module.github_oidc.aws_iam_role.this[each.key]
  id       = each.value
}
`

func importsRepo(imports string) fstest.MapFS {
	return fstest.MapFS{
		"env/admin/identity/main.tf":      {Data: []byte("module \"state_backend\" {}\n")},
		"env/sandbox/identity/main.tf":    {Data: []byte("module \"state_backend\" {}\n")},
		"env/sandbox/identity/imports.tf": {Data: []byte(imports)},
	}
}

func TestCheckImports(t *testing.T) {
	t.Parallel()

	state := []string{
		"module.state_backend.module.s3.aws_s3_bucket.this",
		"module.state_backend_sandbox.module.s3.aws_s3_bucket.this",
		`module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["plan"]`,
		`module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["apply"]`,
		"module.deployment_identity_dev.module.github_oidc.aws_iam_role.this",
		"module.organization_baseline.aws_organizations_account.this",
	}

	t.Run("identity root を持つメンバーの構成物がすべて import に在れば、env と件数の1行で通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckImports(importsRepo(importsSandbox), prior(state), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"sandbox: 管理アカウントの state のメンバーの構成物 2 件のうち、env/sandbox/identity の import block に無いもの 0 件"}, lines)
	})

	t.Run("import に無い resource があれば、env と address を挙げて落ちる", func(t *testing.T) {
		t.Parallel()
		only := "import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"
		lines, err := CheckImports(importsRepo(only), prior(state), decl)
		require.ErrorIs(t, err, ErrImports)
		assert.Contains(t, err.Error(), "sandbox の module.deployment_identity.module.github_oidc.aws_iam_role.this")
		assert.Equal(t, []string{"sandbox: 管理アカウントの state のメンバーの構成物 2 件のうち、env/sandbox/identity の import block に無いもの 1 件"}, lines)
	})

	t.Run("import block が1つも無ければ、構成物をすべて挙げて落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckImports(importsRepo(""), prior(state), decl)
		require.ErrorIs(t, err, ErrImports)
		assert.Contains(t, err.Error(), "module.state_backend.module.s3.aws_s3_bucket.this")
	})

	t.Run("identity root を持たないメンバー（立ち上げの中）の構成物は見ない", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckImports(importsRepo(importsSandbox), prior([]string{"module.state_backend_dev.module.s3.aws_s3_bucket.this"}), decl)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("state が空なら何も求めない", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckImports(importsRepo(""), prior(nil), decl)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckImports(importsRepo(importsSandbox), []byte(`{`), decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("メンバーの import を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckImports(importsRepo("import {\n  id = \"b\"\n}\n"), prior(state), decl)
		require.ErrorIs(t, err, ErrInput)
	})
}

func TestCheckFirstImport(t *testing.T) {
	t.Parallel()

	t.Run("state が空で、取り込みと変更だけなら通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckFirstImport(prior(nil, `["no-op"]`, `["update"]`), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"state に bootstrap の構成物がありません（取り込みの前）。作成 0 件、削除 0 件"}, lines)
	})

	t.Run("state が空で作成を含めば落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior(nil, `["no-op"]`, `["create"]`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
		assert.Contains(t, err.Error(), "作成 1 件、削除 0 件")
	})

	t.Run("state が空で作り直しを含めば、作成と削除に数えて落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior(nil, `["delete", "create"]`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
		assert.Contains(t, err.Error(), "作成 1 件、削除 1 件")
	})

	t.Run("state が bootstrap でない resource だけを持てば、取り込みの前として作成を拒む", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior([]string{"module.other.aws_s3_bucket.this"}, `["create"]`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
	})

	t.Run("state が bootstrap の構成物を持てば、作成を含んでも何も求めない", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckFirstImport(prior([]string{`module.deployment_identity.module.github_oidc.aws_iam_role.this["plan"]`}, `["create"]`), decl)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport([]byte(`{"prior_state": {}}`), decl)
		require.ErrorIs(t, err, ErrInput)
	})
}

func Test_parsePlan(t *testing.T) {
	t.Parallel()

	t.Run("resource_changes が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := parsePlan([]byte(`{}`))
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("空の resource_changes は読める", func(t *testing.T) {
		t.Parallel()
		p, err := parsePlan([]byte(`{"resource_changes": []}`))
		require.NoError(t, err)
		assert.Empty(t, p.ResourceChanges)
	})
}

func Test_planState_priorManaged(t *testing.T) {
	t.Parallel()

	t.Run("入れ子の module の managed の resource を集め、data を除く", func(t *testing.T) {
		t.Parallel()
		p, err := parsePlan([]byte(`{"prior_state": {"values": {"root_module": {
  "resources": [{"address": "aws_s3_bucket.root", "mode": "managed"}, {"address": "data.aws_region.this", "mode": "data"}],
  "child_modules": [{"resources": [{"address": "module.a.aws_iam_role.this", "mode": "managed"}],
    "child_modules": [{"resources": [{"address": "module.a.module.b.aws_kms_key.this", "mode": "managed"}]}]}]}}},
  "resource_changes": []}`))
		require.NoError(t, err)
		assert.Equal(t, []string{"aws_s3_bucket.root", "module.a.aws_iam_role.this", "module.a.module.b.aws_kms_key.this"}, p.priorManaged())
	})

	t.Run("prior_state が無ければ空", func(t *testing.T) {
		t.Parallel()
		p, err := parsePlan([]byte(`{"resource_changes": []}`))
		require.NoError(t, err)
		assert.Empty(t, p.priorManaged())
	})
}

func Test_stripIndex(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		`module.a.aws_iam_role.this["plan"]`:      "module.a.aws_iam_role.this",
		`module.a[0].aws_iam_role.this[each.key]`: "module.a.aws_iam_role.this",
		`module.a.aws_iam_role.this["x]y"]`:       "module.a.aws_iam_role.this",
		`module.a.aws_iam_role.this["x\"]"]`:      "module.a.aws_iam_role.this",
		"module.a.aws_iam_role.this":              "module.a.aws_iam_role.this",
		"module.a.aws_iam_role.this [ 1 ]":        "module.a.aws_iam_role.this",
	} {
		t.Run(in+" の添字を外す", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, stripIndex(in))
		})
	}
}

func Test_unicodeSpace(t *testing.T) {
	t.Parallel()

	t.Run("空白・タブ・改行を空白とし、ほかを空白としない", func(t *testing.T) {
		t.Parallel()
		for _, r := range " \t\n\r" {
			assert.True(t, unicodeSpace(r))
		}
		assert.False(t, unicodeSpace('a'))
	})
}

func Test_memberAddress(t *testing.T) {
	t.Parallel()

	envs := []string{"log-archive", "sandbox"}

	t.Run("メンバーの module の address と env に読み替える", func(t *testing.T) {
		t.Parallel()
		member, env, ok, err := memberAddress(`module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["plan"]`, decl, envs)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "module.deployment_identity.module.github_oidc.aws_iam_role.this", member)
		assert.Equal(t, "log-archive", env)
	})

	for name, addr := range map[string]string{
		"管理アカウント自身の module":       "module.state_backend.module.s3.aws_s3_bucket.this",
		"module の外の resource":     "aws_s3_bucket.this",
		"identity root を持たない env": "module.state_backend_dev.module.s3.aws_s3_bucket.this",
		"bootstrap でないユースケース":     "module.organization_baseline.aws_organizations_account.this",
	} {
		t.Run(name+"は対象にしない", func(t *testing.T) {
			t.Parallel()
			_, _, ok, err := memberAddress(addr, decl, envs)
			require.NoError(t, err)
			assert.False(t, ok)
		})
	}

	t.Run("名前が2つの組に読めれば読めない", func(t *testing.T) {
		t.Parallel()
		d := Decl{ManagementEnv: "admin", Usecases: []string{"a", "a-b"}}
		_, _, _, err := memberAddress("module.a_b_c.x.y", d, []string{"b-c", "c"})
		require.ErrorIs(t, err, ErrInput)
	})
}

func TestReadImports(t *testing.T) {
	t.Parallel()

	t.Run("ファイルをまたいで import の取り込み先を添字を外して読む", func(t *testing.T) {
		t.Parallel()
		fsys := importsRepo(importsSandbox)
		fsys["env/sandbox/identity/more.tf"] = &fstest.MapFile{Data: []byte("import {\n  to = module.state_backend.aws_kms_key.this\n  id = \"k\"\n}\n")}
		fsys["env/sandbox/identity/tests/imports.tftest.hcl"] = &fstest.MapFile{Data: []byte("import {\n}\n")}
		got, err := ReadImports(fsys, "sandbox")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			"module.state_backend.module.s3.aws_s3_bucket.this",
			"module.deployment_identity.module.github_oidc.aws_iam_role.this",
			"module.state_backend.aws_kms_key.this",
		}, got)
	})

	t.Run("identity root が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := ReadImports(importsRepo(""), "dev")
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run(".tf.json が在れば読めない", func(t *testing.T) {
		t.Parallel()
		fsys := importsRepo(importsSandbox)
		fsys["env/sandbox/identity/imports.tf.json"] = &fstest.MapFile{Data: []byte("{}")}
		_, err := ReadImports(fsys, "sandbox")
		require.ErrorIs(t, err, ErrInput)
	})
}

func Test_readImportFile(t *testing.T) {
	t.Parallel()

	read := func(src string) ([]string, error) {
		return readImportFile(fstest.MapFS{"x.tf": {Data: []byte(src)}}, "x.tf")
	}

	t.Run("import のほかの block を読まない", func(t *testing.T) {
		t.Parallel()
		got, err := read("module \"x\" {}\n\nimport {\n  to = module.x.a.b\n  id = \"i\"\n}\n")
		require.NoError(t, err)
		assert.Equal(t, []string{"module.x.a.b"}, got)
	})

	for name, src := range map[string]string{
		"HCL として読めない":           "import {\n",
		"to が無い":                "import {\n  id = \"i\"\n}\n",
		"行頭の import { と読んだ数が違う": "locals {\n  x = <<EOT\nimport {\nEOT\n}\n",
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			_, err := read(src)
			require.ErrorIs(t, err, ErrInput)
		})
	}

	t.Run("ファイルが無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := readImportFile(fstest.MapFS{}, "x.tf")
		require.ErrorIs(t, err, ErrInput)
	})
}
