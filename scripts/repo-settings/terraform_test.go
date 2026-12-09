package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

func identityModule(source, env string) string {
	return "module \"deployment_identity\" {\n  source = " + source + "\n  env    = " + env + "\n}\n"
}

func Test_identityEnvs(t *testing.T) {
	t.Parallel()

	t.Run("deployment-identity を呼ぶ root の env を重複なく昇順で返す", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFile(t, root, "env/b/identity/main.tf", identityModule(`"../../../usecases/deployment-identity"`, `"b"`))
		writeFile(t, root, "env/a/identity/main.tf", identityModule(`"../../../usecases/deployment-identity"`, `"a"`))
		writeFile(t, root, "env/a/identity/again.tf", identityModule(`"../../../usecases/deployment-identity"`, `"a"`))
		writeFile(t, root, "env/a/identity/README.md", "not terraform")
		got, err := identityEnvs(root)
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("deployment-identity を呼ぶ root が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFile(t, root, "env/a/identity/main.tf", identityModule(`"../../../usecases/state-backend"`, `"a"`))
		_, err := identityEnvs(root)
		require.ErrorIs(t, err, errNoIdentityRoot)
	})

	t.Run("env/ が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := identityEnvs(t.TempDir())
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run(".terraform の下は読まない", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFile(t, root, "env/a/identity/main.tf", identityModule(`"../../../usecases/deployment-identity"`, `"a"`))
		writeFile(t, root, "env/a/identity/.terraform/modules/x/main.tf", identityModule(`var.source`, `"z"`))
		got, err := identityEnvs(root)
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, got)
	})

	unreadable := []struct {
		name  string
		setup func(t *testing.T, root string)
	}{
		// 読み飛ばすと、別の root が見つかる限り緑のまま、その root の env が検査から落ちる。
		{"JSON の構成があれば失敗する", func(t *testing.T, root string) {
			writeFile(t, root, "env/b/identity/main.tf.json", `{"module": {}}`)
		}},
		{"symlink があれば失敗する", func(t *testing.T, root string) {
			require.NoError(t, os.Symlink(filepath.Join(root, "env/a"), filepath.Join(root, "env/c")))
		}},
		{"別の module を経由した呼び出しは件数が食い違って失敗する", func(t *testing.T, root string) {
			writeFile(t, root, "env/b/identity/main.tf", "module \"wrap\" {\n  source = \"../../../modules/wrap\"\n  # usecases/deployment-identity を env = \"b\" で呼ぶ\n}\n")
		}},
		{"相対パスでない source は件数が食い違って失敗する", func(t *testing.T, root string) {
			writeFile(t, root, "env/b/identity/main.tf", identityModule(`"git::https://example.com/x.git//usecases/deployment-identity"`, `"b"`))
		}},
	}
	for _, tc := range unreadable {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFile(t, root, "env/a/identity/main.tf", identityModule(`"../../../usecases/deployment-identity"`, `"a"`))
			tc.setup(t, root)
			_, err := identityEnvs(root)
			require.ErrorIs(t, err, errTerraform)
		})
	}

	t.Run("読めない .tf が1つでもあれば失敗する", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFile(t, root, "env/a/identity/main.tf", identityModule(`"../../../usecases/deployment-identity"`, `"a"`))
		writeFile(t, root, "env/a/identity/broken.tf", "module \"x\" {")
		_, err := identityEnvs(root)
		require.ErrorIs(t, err, errTerraform)
	})
}

func Test_moduleEnvs(t *testing.T) {
	t.Parallel()

	target := func(dir string) string { return filepath.Join(dir, identityUseCaseDir) }

	t.Run("source が deployment-identity を指す module だけの env を返す", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		p := writeFile(t, root, "env/a/identity/main.tf",
			identityModule(`"../../../usecases/state-backend"`, `"s"`)+
				identityModule(`"../../../usecases/deployment-identity"`, `"a"`)+
				"resource \"x\" \"y\" {}\n")
		got, mentioned, err := moduleEnvs(p, target(root))
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, got)
		assert.Equal(t, 1, mentioned)
	})

	cases := []struct {
		name string
		body string
	}{
		{"HCL として読めなければ失敗する", "module \"x\" {"},
		{"source が無い module は失敗する", "module \"x\" {\n  env = \"a\"\n}\n"},
		{"source が変数なら失敗する", identityModule(`var.source`, `"a"`)},
		{"env が無ければ失敗する", "module \"x\" {\n  source = \"../../../usecases/deployment-identity\"\n}\n"},
		{"env が変数なら失敗する", identityModule(`"../../../usecases/deployment-identity"`, `var.env`)},
		{"env が文字列でなければ失敗する", identityModule(`"../../../usecases/deployment-identity"`, `1`)},
		{"env が式で組まれていれば失敗する", identityModule(`"../../../usecases/deployment-identity"`, `"${local.env}"`)},
		{"env が空なら失敗する", identityModule(`"../../../usecases/deployment-identity"`, `""`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			p := writeFile(t, root, "env/a/identity/main.tf", tc.body)
			_, _, err := moduleEnvs(p, target(root))
			require.ErrorIs(t, err, errTerraform)
		})
	}

	t.Run("ファイルを読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, _, err := moduleEnvs(filepath.Join(t.TempDir(), "none.tf"), "x")
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func Test_literalString(t *testing.T) {
	t.Parallel()

	body := func(t *testing.T, src string) *hclsyntax.Body {
		t.Helper()
		file, diags := hclsyntax.ParseConfig([]byte(src), "t.tf", hcl.InitialPos)
		require.False(t, diags.HasErrors())
		b, ok := file.Body.(*hclsyntax.Body)
		require.True(t, ok)
		return b
	}

	t.Run("リテラルの文字列を返す", func(t *testing.T) {
		t.Parallel()
		got, err := literalString(body(t, `env = "admin"`), "env")
		require.NoError(t, err)
		assert.Equal(t, "admin", got)
	})

	cases := []struct {
		name string
		src  string
	}{
		{"属性が無ければ失敗する", `other = "x"`},
		{"null なら失敗する", `env = null`},
		{"数なら失敗する", `env = 1`},
		{"変数を参照していれば失敗する", `env = var.env`},
		{"関数を呼んでいれば失敗する", `env = lower("A")`},
		{"空の文字列なら失敗する", `env = ""`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := literalString(body(t, tc.src), "env")
			require.ErrorIs(t, err, errTerraform)
		})
	}
}

func Test_checkIdentityEnvironments(t *testing.T) {
	t.Parallel()

	declared := func(names ...string) []environment {
		out := make([]environment, 0, len(names))
		for _, n := range names {
			out = append(out, environment{Name: n})
		}
		return out
	}

	t.Run("各 env の5つが宣言に在り、宣言の5つがどれも env に当たれば通る", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkIdentityEnvironments([]string{"admin"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock", "copilot")))
	})

	t.Run("2つの env がそれぞれ5つを持てば通る", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkIdentityEnvironments([]string{"admin", "security"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock",
				"security-plan", "security-apply", "security-apply-identity", "security-unlock-identity", "security-unlock")))
	})

	t.Run("2つ目の env の unlock が宣言に無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		err := checkIdentityEnvironments([]string{"admin", "security"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock",
				"security-plan", "security-apply", "security-apply-identity", "security-unlock-identity"))
		require.ErrorIs(t, err, errEnvironmentMismatch)
		assert.Contains(t, err.Error(), "environment security-unlock が宣言にありません")
	})

	t.Run("信頼条件が名指す environment が宣言に無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		// 宣言に無い名前を workflow が参照すると、GitHub は保護なしの environment を作る。
		err := checkIdentityEnvironments([]string{"admin", "dev"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock"))
		require.ErrorIs(t, err, errEnvironmentMismatch)
		assert.Contains(t, err.Error(), "environment dev-plan が宣言にありません; environment dev-apply-identity が宣言にありません; environment dev-apply が宣言にありません; environment dev-unlock-identity が宣言にありません; environment dev-unlock が宣言にありません")
	})

	t.Run("env を限る種別の role は、その env にだけ求める", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkIdentityEnvironments([]string{"admin", "sandbox"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock",
				"sandbox-plan", "sandbox-apply", "sandbox-apply-identity", "sandbox-unlock-identity", "sandbox-unlock", "sandbox-integration", "sandbox-integration-config", "sandbox-cleanup")))
	})

	t.Run("env を限る種別の role が、その env の宣言に無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		err := checkIdentityEnvironments([]string{"sandbox"},
			declared("sandbox-plan", "sandbox-apply", "sandbox-apply-identity", "sandbox-unlock-identity", "sandbox-unlock"))
		require.ErrorIs(t, err, errEnvironmentMismatch)
		assert.Contains(t, err.Error(), "environment sandbox-integration が宣言にありません")
		assert.Contains(t, err.Error(), "environment sandbox-integration-config が宣言にありません")
		assert.Contains(t, err.Error(), "environment sandbox-cleanup が宣言にありません")
	})

	t.Run("env を限る種別の role を、対象でない env に宣言すれば失敗する", func(t *testing.T) {
		t.Parallel()
		err := checkIdentityEnvironments([]string{"admin"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock", "admin-integration", "admin-cleanup"))
		require.ErrorIs(t, err, errEnvironmentMismatch)
		assert.Contains(t, err.Error(), "environment admin-integration の role を env admin には作りません")
		assert.Contains(t, err.Error(), "environment admin-cleanup の role を env admin には作りません")
	})

	t.Run("どの env にも当たらない宣言は失敗する", func(t *testing.T) {
		t.Parallel()
		err := checkIdentityEnvironments([]string{"admin"},
			declared("admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock", "old-apply"))
		require.ErrorIs(t, err, errEnvironmentMismatch)
		assert.Contains(t, err.Error(), "environment old-apply に当たる deployment-identity の env がありません")
	})
}

func Test_identityBase(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		base   string
		wantOK bool
	}{
		{"admin-plan", "admin", true},
		{"admin-apply", "admin", true},
		{"admin-apply-identity", "admin", true},
		{"admin-unlock-identity", "admin", true},
		{"admin-unlock", "admin", true},
		{"x-identity-apply", "x-identity", true},
		{"copilot", "", false},
		{"-plan", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, ok := identityBase(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.base, base)
		})
	}
}

func Test_splitIdentity(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, base, suffix string
		wantOK             bool
	}{
		{"admin-plan", "admin", "-plan", true},
		{"admin-apply", "admin", "-apply", true},
		{"admin-apply-identity", "admin", "-apply-identity", true},
		{"admin-unlock-identity", "admin", "-unlock-identity", true},
		{"admin-unlock", "admin", "-unlock", true},
		{"admin-unlocker", "", "", false},
		{"-plan", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, suffix, ok := splitIdentity(tc.name)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.base, base)
			assert.Equal(t, tc.suffix, suffix)
		})
	}
}

func Test_checkDeployEnvs(t *testing.T) {
	t.Parallel()

	admin := branchdecl.DeployBranch{Branch: "admin", Env: "admin", From: []string{"release/"}}
	sandbox := &branchdecl.Validation{Env: "sandbox"}
	cases := []struct {
		name       string
		envs       []string
		deploy     []branchdecl.DeployBranch
		validation *branchdecl.Validation
		wantErr    string
	}{
		{"各 env にデプロイブランチが在れば通る", []string{"admin"}, []branchdecl.DeployBranch{admin, {Branch: "production"}}, nil, ""},
		{"env にデプロイブランチが無ければ拒む", []string{"admin", "dev"}, []branchdecl.DeployBranch{admin}, nil, "env dev のデプロイブランチがありません"},
		{"env を持たないデプロイブランチは env に数えない", []string{"admin"}, []branchdecl.DeployBranch{{Branch: "admin"}}, nil, "env admin のデプロイブランチがありません"},
		{"deployment-identity に無い env を指すデプロイブランチは拒む", []string{"admin"}, []branchdecl.DeployBranch{admin, {Branch: "develop", Env: "dev", From: []string{"release/"}}}, nil, "デプロイブランチ develop の env dev を deployment-identity が持ちません"},
		{"validation が名指す env はデプロイブランチが無くても通る", []string{"admin", "sandbox"}, []branchdecl.DeployBranch{admin}, sandbox, ""},
		{"validation が名指す env の root が無くても通る", []string{"admin"}, []branchdecl.DeployBranch{admin}, sandbox, ""},
		{"validation が名指さない env にデプロイブランチが無ければ拒む", []string{"admin", "dev", "sandbox"}, []branchdecl.DeployBranch{admin}, sandbox, "env dev のデプロイブランチがありません"},
		{"validation が無ければ同じ名前の env もデプロイブランチを要る", []string{"admin", "sandbox"}, []branchdecl.DeployBranch{admin}, nil, "env sandbox のデプロイブランチがありません"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkDeployEnvs(tc.envs, branches{Deploy: tc.deploy, Lines: branchdecl.Lines{Release: "release/"}, Revert: "revert/", Validation: tc.validation})
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errDeployMismatch)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func Test_hasIdentityRoot(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for path, body := range files {
			full := filepath.Join(root, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
			require.NoError(t, os.WriteFile(full, []byte(body), 0o600))
		}
		return root
	}

	t.Run("identity root に .tf が在れば真を返す", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(write(t, map[string]string{"env/sandbox/identity/main.tf": ""}), "sandbox")
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("ディレクトリが無ければ偽を返す", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(write(t, map[string]string{"env/admin/identity/main.tf": ""}), "sandbox")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("空のディレクトリなら偽を返す", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "env", "sandbox", "identity"), 0o750))
		got, err := hasIdentityRoot(root, "sandbox")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("テストと .tf でないファイルだけなら偽を返す", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(write(t, map[string]string{
			"env/sandbox/identity/tests/imports.tftest.hcl": "",
			"env/sandbox/identity/README.md":                "",
		}), "sandbox")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("x.tf という名前のディレクトリは root とみなさない", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(write(t, map[string]string{"env/sandbox/identity/x.tf/main.tf": ""}), "sandbox")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("workload root だけでは偽を返す", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(write(t, map[string]string{"env/sandbox/main.tf": ""}), "sandbox")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("env が空なら木を読まずに偽を返す", func(t *testing.T) {
		t.Parallel()
		got, err := hasIdentityRoot(filepath.Join(t.TempDir(), "missing"), "")
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("identity root の .tf が symlink ならエラーを返す", func(t *testing.T) {
		t.Parallel()
		root := write(t, map[string]string{"env/sandbox/real.tf": ""})
		require.NoError(t, os.MkdirAll(filepath.Join(root, "env", "sandbox", "identity"), 0o750))
		require.NoError(t, os.Symlink(filepath.Join(root, "env", "sandbox", "real.tf"), filepath.Join(root, "env", "sandbox", "identity", "main.tf")))
		_, err := hasIdentityRoot(root, "sandbox")
		require.ErrorIs(t, err, errTerraform)
		assert.Contains(t, err.Error(), "symlink")
	})

	t.Run("identity root に .tf.json が在ればエラーを返す", func(t *testing.T) {
		t.Parallel()
		_, err := hasIdentityRoot(write(t, map[string]string{"env/sandbox/identity/main.tf.json": "{}"}), "sandbox")
		require.ErrorIs(t, err, errTerraform)
		assert.Contains(t, err.Error(), "JSON")
	})

	t.Run("identity がファイルなら ENOTDIR と読んだパスを返す", func(t *testing.T) {
		t.Parallel()
		_, err := hasIdentityRoot(write(t, map[string]string{"env/sandbox/identity": ""}), "sandbox")
		require.ErrorIs(t, err, syscall.ENOTDIR)
		assert.Contains(t, err.Error(), filepath.Join("env", "sandbox", "identity"))
	})

	t.Run("identity ディレクトリが読めなければエラーを返す", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いディレクトリも読めるため検証できない")
		root := write(t, map[string]string{"env/sandbox/identity/main.tf": ""})
		dir := filepath.Join(root, "env", "sandbox", "identity")
		require.NoError(t, os.Chmod(dir, 0o000))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		_, err := hasIdentityRoot(root, "sandbox")
		require.ErrorIs(t, err, fs.ErrPermission)
	})
}

func Test_environmentEnvs(t *testing.T) {
	t.Parallel()

	t.Run("検証の器の root が無ければ、その env を外す", func(t *testing.T) {
		t.Parallel()
		identity := []string{"admin", "sandbox", "security"}
		got, err := environmentEnvs(identity, "sandbox", false)
		require.NoError(t, err)
		assert.Equal(t, []string{"admin", "security"}, got)
		assert.Equal(t, []string{"admin", "sandbox", "security"}, identity, "元の一覧を書き換えない")
	})

	t.Run("同じ env が重複していても、すべて外す", func(t *testing.T) {
		t.Parallel()
		got, err := environmentEnvs([]string{"sandbox", "admin", "sandbox"}, "sandbox", false)
		require.NoError(t, err)
		assert.Equal(t, []string{"admin"}, got)
	})

	t.Run("検証の器の root が在れば、そのまま返す", func(t *testing.T) {
		t.Parallel()
		got, err := environmentEnvs([]string{"admin", "sandbox"}, "sandbox", true)
		require.NoError(t, err)
		assert.Equal(t, []string{"admin", "sandbox"}, got)
	})

	t.Run("検証の器の root が在るのに、その env の deployment-identity が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := environmentEnvs([]string{"admin"}, "sandbox", true)
		require.ErrorIs(t, err, errValidationRoot)
		assert.Contains(t, err.Error(), "env/sandbox/identity")
	})

	t.Run("validation が無ければ、どの env も外さない", func(t *testing.T) {
		t.Parallel()
		got, err := environmentEnvs([]string{"admin", "security"}, "", false)
		require.NoError(t, err)
		assert.Equal(t, []string{"admin", "security"}, got)
	})
}
