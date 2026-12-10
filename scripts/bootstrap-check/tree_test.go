package main

import (
	"errors"
	"os"
	"path"
	"sort"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cleanMain = `module "organization_baseline" {
	source = "../../../usecases/organization-baseline"

	bootstrapping = []
}
`
	cleanProviders = `provider "aws" {
	region = "ap-northeast-1"
}
`
	// memberProvider は、立ち上げの間の providers.tf の形（member-bootstrap.md の 1）。
	memberProvider = `provider "aws" {
	alias  = "security"
	region = "ap-northeast-1"

	assume_role {
		role_arn = "arn:aws:iam::${module.organization_baseline.bootstrapping_account_ids["security"]}:role/OrganizationAccountAccessRole"
	}
}
`
)

// fakeTree は、identityDir の .tf を名前から内容への map で持つ glob と readFile を返す。
func fakeTree(files map[string]string) (func(string) ([]string, error), func(string) ([]byte, error)) {
	glob := func(pattern string) ([]string, error) {
		var out []string

		for name := range files {
			if ok, _ := path.Match(pattern, name); ok {
				out = append(out, name)
			}
		}

		sort.Strings(out)

		return out, nil
	}

	read := func(name string) ([]byte, error) {
		s, ok := files[name]
		if !ok {
			return nil, os.ErrNotExist
		}

		return []byte(s), nil
	}

	return glob, read
}

func tree(main, providers string) map[string]string {
	return map[string]string{
		identityDir + "/main.tf":      main,
		identityDir + "/providers.tf": providers,
	}
}

func Test_treeCheck(t *testing.T) {
	t.Parallel()

	t.Run("見る source は、identity root から usecases/organization-baseline を指す", func(t *testing.T) {
		t.Parallel()

		// 固定値は同じ定数を使うので、定数の深さの誤りはほかのケースでは落ちない。
		assert.Equal(t, "usecases/organization-baseline", path.Join(identityDir, orgBaselineSource))
	})

	t.Run("desc は段2-4 の前提を名指し、aws を起動せずに木の判定を返す", func(t *testing.T) {
		t.Parallel()

		glob, read := fakeTree(tree(cleanMain, memberProvider))
		c := treeCheck(glob, read)

		assert.Equal(t, "段2-4 の前提 env/admin/identity が立ち上げの中のメンバーアカウントを持たない", c.desc)

		v, err := c.eval(newQuery(func(args ...string) awsResult {
			t.Errorf("aws を起動した: %v", args)

			return awsResult{}
		}, testRegion))

		require.NoError(t, err)
		assert.False(t, v.ok)
		assert.Contains(t, v.reason, "provider aws.security")
	})
}

func Test_bootstrapFreeTree(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		files map[string]string
		want  verdict
	}{
		"bootstrapping が空で、provider が module を参照しなければ ok": {
			files: tree(cleanMain, cleanProviders),
			want:  verdict{ok: true},
		},
		"bootstrapping を省いた形（既定の []）も ok": {
			files: tree("module \"organization_baseline\" {\n  source = \"../../../usecases/organization-baseline\"\n}\n", cleanProviders),
			want:  verdict{ok: true},
		},
		"bootstrapping にアカウントが在れば NG": {
			files: tree("module \"organization_baseline\" {\n  source        = \"../../../usecases/organization-baseline\"\n  bootstrapping = [\"security\", \"log-archive\"]\n}\n", cleanProviders),
			want:  verdict{reason: "env/admin/identity/main.tf: bootstrapping に立ち上げの中のアカウントが 2 個在る"},
		},
		"bootstrapping が直書きでなければ、読めないものとして NG": {
			files: tree("module \"organization_baseline\" {\n  source        = \"../../../usecases/organization-baseline\"\n  bootstrapping = local.waves\n}\n", cleanProviders),
			want:  verdict{reason: "env/admin/identity/main.tf: bootstrapping が、リストの直書きではない"},
		},
		"bootstrapping が空でも、provider が module の出力を参照すれば NG": {
			files: tree(cleanMain, cleanProviders+memberProvider),
			want:  verdict{reason: "env/admin/identity/providers.tf: provider aws.security が module の出力（module.organization_baseline）を参照する"},
		},
		"両方が崩れていれば、両方の理由を出す": {
			files: tree("module \"organization_baseline\" {\n  source        = \"../../../usecases/organization-baseline\"\n  bootstrapping = [\"sandbox\"]\n}\n", memberProvider),
			want:  verdict{reason: "env/admin/identity/main.tf: bootstrapping に立ち上げの中のアカウントが 1 個在る。env/admin/identity/providers.tf: provider aws.security が module の出力（module.organization_baseline）を参照する"},
		},
		"organization-baseline の module が無ければ、検査の対象を失ったものとして NG": {
			files: tree("module \"other\" {\n  source = \"../../usecases/state-backend\"\n}\n", cleanProviders),
			want:  verdict{reason: "source が ../../../usecases/organization-baseline の module が1つではない（0 個）"},
		},
		"organization-baseline の module が2つなら NG": {
			files: map[string]string{
				identityDir + "/main.tf":  cleanMain,
				identityDir + "/extra.tf": "module \"organization_baseline_2\" {\n  source = \"../../../usecases/organization-baseline\"\n}\n",
			},
			want: verdict{reason: "source が ../../../usecases/organization-baseline の module が1つではない（2 個）"},
		},
		".tf が1つも無ければ NG": {
			files: map[string]string{},
			want:  verdict{reason: "env/admin/identity に .tf が無い"},
		},
		"HCL として読めなければ NG": {
			files: tree(cleanMain, "provider \"aws\" {\n"),
			want:  verdict{reason: "env/admin/identity/providers.tf を HCL として読めない: "},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			glob, read := fakeTree(tc.files)
			got := bootstrapFreeTree(glob, read)

			assert.Equal(t, tc.want.ok, got.ok)

			if name == "HCL として読めなければ NG" {
				assert.Contains(t, got.reason, tc.want.reason)

				return
			}

			assert.Equal(t, tc.want.reason, got.reason)
		})
	}

	t.Run("列挙が失敗すれば NG に理由を添える", func(t *testing.T) {
		t.Parallel()

		got := bootstrapFreeTree(func(string) ([]string, error) { return nil, errors.New("boom") }, nil)

		assert.Equal(t, verdict{reason: "env/admin/identity の .tf を列挙できない: boom"}, got)
	})

	t.Run("列挙したファイルが読めなければ NG に理由を添える", func(t *testing.T) {
		t.Parallel()

		glob := func(string) ([]string, error) { return []string{identityDir + "/main.tf"}, nil }
		got := bootstrapFreeTree(glob, func(string) ([]byte, error) { return nil, errors.New("denied") })

		assert.Equal(t, verdict{reason: "env/admin/identity/main.tf を読めない: denied"}, got)
	})
}

// parseBlock は、src の最初の block を返す。
func parseBlock(t *testing.T, src string) *hclsyntax.Block {
	t.Helper()

	f, diags := hclsyntax.ParseConfig([]byte(src), "x.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())

	body, ok := f.Body.(*hclsyntax.Body)
	require.True(t, ok)
	require.NotEmpty(t, body.Blocks)

	return body.Blocks[0]
}

func Test_moduleSource(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want string
	}{
		"直書きの source を返す": {"module \"a\" {\n  source = \"../../usecases/x\"\n}\n", "../../usecases/x"},
		"source が無ければ空":   {"module \"a\" {\n}\n", ""},
		"直書きでなければ空":       {"module \"a\" {\n  source = local.s\n}\n", ""},
		"文字列でなければ空":       {"module \"a\" {\n  source = 1\n}\n", ""},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, moduleSource(parseBlock(t, tc.src)))
		})
	}
}

func Test_bootstrappingProblem(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want string
	}{
		"空のリストなら理由は無い":   {"module \"a\" {\n  bootstrapping = []\n}\n", ""},
		"省けば理由は無い":       {"module \"a\" {\n}\n", ""},
		"要素が在れば数を出す":     {"module \"a\" {\n  bootstrapping = [\"dev\"]\n}\n", "bootstrapping に立ち上げの中のアカウントが 1 個在る"},
		"リストの直書きでなければ理由": {"module \"a\" {\n  bootstrapping = var.b\n}\n", "bootstrapping が、リストの直書きではない"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, bootstrappingProblem(parseBlock(t, tc.src)))
		})
	}
}

func Test_moduleRefs(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want []string
	}{
		"module を参照しなければ空":  {cleanProviders, nil},
		"入れ子の block の参照も拾う": {memberProvider, []string{"module.organization_baseline"}},
		"同じ module は1回、別の module は別に出す": {
			"provider \"aws\" {\n  region = module.a.r\n  x      = module.a.y\n  y      = module.b.z\n}\n",
			[]string{"module.a", "module.b"},
		},
		"module 以外の参照は拾わない": {"provider \"aws\" {\n  region = var.region\n  x      = local.y\n}\n", nil},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, moduleRefs(parseBlock(t, tc.src).Body))
		})
	}
}

func Test_providerName(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want string
	}{
		"alias が無ければ名前だけ":     {cleanProviders, "aws"},
		"alias の直書きを足す":       {memberProvider, "aws.security"},
		"alias が直書きでなければ名前だけ": {"provider \"aws\" {\n  alias = local.a\n}\n", "aws"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, providerName(parseBlock(t, tc.src)))
		})
	}
}
