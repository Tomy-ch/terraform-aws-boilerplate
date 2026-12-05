package bootstrapclose

import (
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prior は、prior_state に addresses を持つ plan の JSON。changes は resource_changes の change の並び。
func prior(addresses []string, changes ...string) []byte {
	res := make([]string, 0, len(addresses))
	for _, a := range addresses {
		res = append(res, `{"address": `+strconv.Quote(a)+`, "mode": "managed"}`)
	}
	rc := make([]string, 0, len(changes))
	for _, c := range changes {
		rc = append(rc, `{"address": "x.y", "mode": "managed", "change": `+c+`}`)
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

	t.Run("メンバーの identity root が1つも無ければ、メンバーの構成物があっても何も求めない", func(t *testing.T) {
		t.Parallel()
		fsys := fstest.MapFS{"env/admin/identity/main.tf": {Data: []byte("module \"state_backend\" {}\n")}}
		lines, err := CheckImports(fsys, prior(state), decl)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("2つの env がともに欠ければ、env ごとに挙げる", func(t *testing.T) {
		t.Parallel()
		fsys := importsRepo("")
		fsys["env/log-archive/identity/main.tf"] = &fstest.MapFile{Data: []byte("module \"state_backend\" {}\n")}
		_, err := CheckImports(fsys, prior(append(state, "module.state_backend_log_archive.aws_kms_key.this")), decl)
		require.ErrorIs(t, err, ErrImports)
		assert.Contains(t, err.Error(), "log-archive の module.state_backend.aws_kms_key.this; sandbox の ")
	})

	t.Run("別の env の import にだけ在る構成物は、その env の取り込みに数えない", func(t *testing.T) {
		t.Parallel()
		fsys := importsRepo(importsSandbox)
		fsys["env/log-archive/identity/main.tf"] = &fstest.MapFile{Data: []byte("module \"state_backend\" {}\n")}
		_, err := CheckImports(fsys, prior([]string{"module.state_backend_log_archive.module.s3.aws_s3_bucket.this"}), decl)
		require.ErrorIs(t, err, ErrImports)
		assert.Contains(t, err.Error(), "log-archive の module.state_backend.module.s3.aws_s3_bucket.this")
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
		assert.Contains(t, err.Error(), "env/sandbox/identity/imports.tf:1: import block の to がありません")
	})
}

func TestCheckFirstImport(t *testing.T) {
	t.Parallel()

	t.Run("state が空で、取り込みと変更だけなら通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckFirstImport(prior(nil, `{"actions": ["no-op"], "importing": {"id": "i"}}`, `{"actions": ["update"], "importing": {"id": "i"}}`), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"state に bootstrap の構成物がありません（取り込みの前）。作成 0 件、削除 0 件"}, lines)
	})

	t.Run("state が空で作成を含めば落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior(nil, `{"actions": ["no-op"], "importing": {"id": "i"}}`, `{"actions": ["create"]}`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
		assert.Contains(t, err.Error(), "作成 1 件、削除 0 件")
	})

	t.Run("state が空で作り直しを含めば、作成と削除に数えて落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior(nil, `{"actions": ["delete", "create"], "importing": {"id": "i"}}`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
		assert.Contains(t, err.Error(), "作成 1 件、削除 1 件")
	})

	t.Run("state が bootstrap でない resource だけを持てば、取り込みの前として作成を拒む", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior([]string{"module.other.aws_s3_bucket.this"}, `{"actions": ["create"]}`), decl)
		require.ErrorIs(t, err, ErrFirstImport)
	})

	t.Run("state が bootstrap の構成物を持てば、作成を含んでも何も求めない", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckFirstImport(prior([]string{`module.deployment_identity.module.github_oidc.aws_iam_role.this["plan"]`}, `{"actions": ["create"]}`), decl)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport([]byte(`{"prior_state": {}}`), decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("data の読み取りは作成に数えない", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckFirstImport([]byte(`{"resource_changes": [{"address": "data.aws_region.this", "mode": "data", "change": {"actions": ["create"]}}]}`), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"state に bootstrap の構成物がありません（取り込みの前）。作成 0 件、削除 0 件"}, lines)
	})

	t.Run("prior_state が無いのに、取り込みでない既存の resource の変更があれば、state を読めていないとして読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckFirstImport(prior(nil, `{"actions": ["update"]}`), decl)
		require.ErrorIs(t, err, ErrInput)
		assert.Contains(t, err.Error(), "x.y が既存の resource の操作（update）")
	})
}

func TestCheckMemberDelete(t *testing.T) {
	t.Parallel()

	// change は1件の resource_changes。prior_state には同じ address を置き、既存の resource の操作として読ませる。
	plan := func(addr, actions string) []byte {
		return []byte(`{"prior_state": {"values": {"root_module": {"resources": [{"address": ` + strconv.Quote(addr) + `, "mode": "managed"}]}}}, ` +
			`"resource_changes": [{"address": ` + strconv.Quote(addr) + `, "mode": "managed", "change": {"actions": ` + actions + `}}]}`)
	}

	for name, c := range map[string]struct{ addr, actions string }{
		"メンバーの構成物の削除は落ちる":                      {"module.state_backend_sandbox.module.s3.aws_s3_bucket.this", `["delete"]`},
		"メンバーの構成物の置換は削除を含むので落ちる":               {"module.state_backend_dev.module.kms.aws_kms_key.this", `["create", "delete"]`},
		"for_each の instance の削除も落ちる":          {`module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["plan"]`, `["delete"]`},
		"identity root を持たないメンバーの構成物の削除も落ちる":   {"module.state_backend_stg.module.s3.aws_s3_bucket.this", `["delete"]`},
		"削除が先の置換も落ちる":                          {"module.state_backend_dev.module.kms.aws_kms_key.this", `["delete", "create"]`},
		"module の for_each の instance の削除も落ちる": {`module.state_backend_dev["a.b"].aws_s3_bucket.this`, `["delete"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lines, err := CheckMemberDelete(plan(c.addr, c.actions), decl)
			require.ErrorIs(t, err, ErrMemberDelete)
			assert.Contains(t, err.Error(), c.addr)
			assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 0 件"}, lines)
		})
	}

	for name, c := range map[string]struct{ addr, actions string }{
		"removed block の手放し（forget）は削除でないので通る": {"module.state_backend_sandbox.module.s3.aws_s3_bucket.this", `["forget"]`},
		"メンバーの構成物の変更は通る":                       {"module.state_backend_sandbox.module.s3.aws_s3_bucket.this", `["update"]`},
		"管理アカウント自身の構成物の削除はこの判定の外":              {"module.state_backend.module.s3.aws_s3_bucket.this", `["delete"]`},
		"bootstrap でない module の削除はこの判定の外":      {"module.organization_baseline.aws_organizations_account.this", `["delete"]`},
		"module の外の resource の削除はこの判定の外":       {"aws_s3_bucket.state_backend_dev", `["delete"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lines, err := CheckMemberDelete(plan(c.addr, c.actions), decl)
			require.NoError(t, err)
			assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件"}, lines)
		})
	}

	t.Run("data の削除は数えない", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"resource_changes": [{"address": "module.state_backend_dev.data.aws_region.this", "mode": "data", "change": {"actions": ["delete"]}}]}`)
		lines, err := CheckMemberDelete(raw, decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件"}, lines)
	})

	t.Run("削除が2件なら address を並べて数える", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"prior_state": {"values": {"root_module": {"resources": [{"address": "a.b", "mode": "managed"}]}}}, "resource_changes": [` +
			`{"address": "module.state_backend_stg.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}},` +
			`{"address": "module.deployment_identity_dev.aws_iam_role.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`)
		lines, err := CheckMemberDelete(raw, decl)
		require.ErrorIs(t, err, ErrMemberDelete)
		assert.Contains(t, err.Error(), "module.deployment_identity_dev.aws_iam_role.this・module.state_backend_stg.aws_s3_bucket.this")
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 2 件、その module の外への移動 0 件"}, lines)
	})

	moved := func(from, to string) []byte {
		return []byte(`{"prior_state": {"values": {"root_module": {"resources": [{"address": ` + strconv.Quote(from) + `, "mode": "managed"}]}}}, ` +
			`"resource_changes": [{"address": ` + strconv.Quote(to) + `, "previous_address": ` + strconv.Quote(from) + `, "mode": "managed", "change": {"actions": ["no-op"]}}]}`)
	}

	t.Run("メンバーの構成物を module の外へ移せば、後の削除を見逃すので落ちる", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMemberDelete(moved("module.state_backend_dev.aws_s3_bucket.this", "module.sbd.aws_s3_bucket.this"), decl)
		require.ErrorIs(t, err, ErrMemberDelete)
		assert.Contains(t, err.Error(), "module.state_backend_dev.aws_s3_bucket.this → module.sbd.aws_s3_bucket.this")
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 1 件"}, lines)
	})

	t.Run("メンバーの構成物を別のメンバーの module へ移しても落ちる", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMemberDelete(moved("module.state_backend_dev.aws_s3_bucket.this", "module.state_backend_stg.aws_s3_bucket.this"), decl)
		require.ErrorIs(t, err, ErrMemberDelete)
		assert.Contains(t, err.Error(), "module.state_backend_dev.aws_s3_bucket.this → module.state_backend_stg.aws_s3_bucket.this")
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 1 件"}, lines)
	})

	t.Run("メンバーの構成物を module の外の resource へ移しても落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete(moved("module.state_backend_dev.aws_s3_bucket.this", "aws_s3_bucket.this"), decl)
		require.ErrorIs(t, err, ErrMemberDelete)
		assert.Contains(t, err.Error(), "module.state_backend_dev.aws_s3_bucket.this → aws_s3_bucket.this")
	})

	t.Run("同じ module の別の添字への移動は通る", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete(moved(`module.state_backend_dev["a"].aws_s3_bucket.this`, `module.state_backend_dev["b"].aws_s3_bucket.this`), decl)
		require.NoError(t, err)
	})

	t.Run("メンバーでない module から、メンバーの module へ移すのは通る", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete(moved("module.old.aws_s3_bucket.this", "module.state_backend_dev.aws_s3_bucket.this"), decl)
		require.NoError(t, err)
	})

	t.Run("削除と移動が同じ plan に混ざれば、両方を数えて address を削除、移動の順に並べる", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"prior_state": {"values": {"root_module": {"resources": [{"address": "a.b", "mode": "managed"}]}}}, "resource_changes": [` +
			`{"address": "module.z.aws_s3_bucket.this", "previous_address": "module.state_backend_stg.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}},` +
			`{"address": "module.y.aws_s3_bucket.this", "previous_address": "module.state_backend_dev.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}},` +
			`{"address": "module.state_backend_prd.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`)
		lines, err := CheckMemberDelete(raw, decl)
		require.ErrorIs(t, err, ErrMemberDelete)
		assert.Contains(t, err.Error(), "module.state_backend_prd.aws_s3_bucket.this・module.state_backend_dev.aws_s3_bucket.this → module.y.aws_s3_bucket.this・module.state_backend_stg.aws_s3_bucket.this → module.z.aws_s3_bucket.this")
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 2 件"}, lines)
	})

	t.Run("同じ module の中の移動は通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMemberDelete(moved(`module.state_backend_dev.aws_s3_bucket.this`, `module.state_backend_dev.aws_s3_bucket.that`), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件"}, lines)
	})

	t.Run("メンバーでない module からの移動はこの判定の外", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMemberDelete(moved("module.old.aws_s3_bucket.this", "module.new.aws_s3_bucket.this"), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件"}, lines)
	})

	t.Run("空の resource_changes は0件で通る", func(t *testing.T) {
		t.Parallel()
		lines, err := CheckMemberDelete([]byte(`{"resource_changes": []}`), decl)
		require.NoError(t, err)
		assert.Equal(t, []string{"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件"}, lines)
	})

	t.Run("resource_changes が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete([]byte(`{}`), decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete([]byte(`{`), decl)
		require.ErrorIs(t, err, ErrInput)
	})

	t.Run("prior_state が無いのに削除があれば、state を読めていないとして読めない", func(t *testing.T) {
		t.Parallel()
		_, err := CheckMemberDelete([]byte(`{"resource_changes": [{"address": "module.state_backend_dev.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`), decl)
		require.ErrorIs(t, err, ErrInput)
	})
}

func Test_memberModule(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		addr, want string
		member     bool
	}{
		"メンバーの module の名前を返す":                {"module.state_backend_dev.module.s3.aws_s3_bucket.this", "state_backend_dev", true},
		"module の添字を外して名前を返す":                {`module.deployment_identity_log_archive["a.b"].aws_iam_role.this`, "deployment_identity_log_archive", true},
		"管理アカウント自身の module はメンバーでない":         {"module.state_backend.aws_s3_bucket.this", "state_backend", false},
		"bootstrap でない module はメンバーでない":      {"module.organization_baseline.aws_s3_bucket.this", "organization_baseline", false},
		"module の外の resource は名前を持たない":       {"aws_s3_bucket.state_backend_dev", "", false},
		"空の address は名前を持たない":                {"", "", false},
		"ユースケース名の後に _ が無い module はメンバーでない":   {"module.state_backendx.aws_s3_bucket.this", "state_backendx", false},
		"module の名前だけの address でもメンバーの名前を返す": {"module.state_backend_dev", "state_backend_dev", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, member := memberModule(c.addr, decl)
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.member, member)
		})
	}
}

func Test_parsePlan(t *testing.T) {
	t.Parallel()

	for _, action := range []string{"no-op", "update", "delete"} {
		t.Run("prior_state が無いのに、取り込みでない "+action+" があれば読めない", func(t *testing.T) {
			t.Parallel()
			_, err := parsePlan(prior(nil, `{"actions": ["`+action+`"]}`))
			require.ErrorIs(t, err, ErrInput)
		})
	}

	t.Run("prior_state が無くても、取り込みと作成だけなら読める", func(t *testing.T) {
		t.Parallel()
		_, err := parsePlan(prior(nil, `{"actions": ["no-op"], "importing": {"id": "i"}}`, `{"actions": ["create"]}`))
		require.NoError(t, err)
	})

	t.Run("prior_state に resource が在れば、変更の種類を問わず読める", func(t *testing.T) {
		t.Parallel()
		_, err := parsePlan(prior([]string{"a.b"}, `{"actions": ["update"]}`))
		require.NoError(t, err)
	})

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

	t.Run(".tf の名前のディレクトリと .tf でないファイルは読まない", func(t *testing.T) {
		t.Parallel()
		fsys := importsRepo(importsSandbox)
		fsys["env/sandbox/identity/x.tf/main.tf"] = &fstest.MapFile{Data: []byte("import {\n")}
		fsys["env/sandbox/identity/x.tf.json/main.tf"] = &fstest.MapFile{Data: []byte("import {\n")}
		fsys["env/sandbox/identity/README.md"] = &fstest.MapFile{Data: []byte("import {\n")}
		got, err := ReadImports(fsys, "sandbox")
		require.NoError(t, err)
		assert.Len(t, got, 2)
	})

	t.Run("import block の無い root は空を返す", func(t *testing.T) {
		t.Parallel()
		got, err := ReadImports(importsRepo(""), "sandbox")
		require.NoError(t, err)
		assert.Empty(t, got)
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
		"字下げした import {":        "  import {\n    to = module.x.a.b\n    id = \"i\"\n  }\n",
		"ラベルの付いた import":        "import \"x\" {\n  to = module.x.a.b\n  id = \"i\"\n}\n",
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
