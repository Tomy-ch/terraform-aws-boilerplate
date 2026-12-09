package main

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	repo     = "/repo"
	bin      = "/repo/bin"
	work     = "/work/test-sandbox-state-backend"
	declPath = "scripts/replica-test/expected/state-backend.json"
	thisRun  = "itsb1a2b3c4d1"
	region   = "ap-northeast-1"
	resident = "tabp"
	profile  = "tabp-sandbox-ci-integration"
	account  = "111111111111"

	sbDir   = "/repo/usecases/state-backend/tests/integration/"
	roleARN = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"
	lock    = "/repo/usecases/state-backend/reference/.terraform.lock.hcl"
)

// versionsDecl は、版を消す destroy の3段を持つ宣言。
const versionsDecl = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-tfstate","output":"state_bucket_name"}],"delete":"nuke"}},
"residue":[],"probes":["backend-write","e2e","deny"],"destroy":["not-empty","empty-versions","clean"]}`

// postDecl は、destroy が clean だけで、後の段を持つ宣言。
const postDecl = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-tfstate","output":"state_bucket_name"}],"delete":"none"}},
"residue":[],"probes":["e2e"],"post_probes":["after"],"destroy":["clean"]}`

const versionsSteps = `{"steps":[{"name":"backend-write","flags":["fixture"],"fixture":"backend-write"},` +
	`{"name":"deny","flags":["region","resident"]},{"name":"e2e","flags":["region"]}]}`

const postSteps = `{"steps":[{"name":"after","flags":["fixture"],"fixture":"replica"},{"name":"e2e","flags":["region"]}]}`

var validArgs = []string{
	"-decl", declPath, "-work", work, "-bin", bin, "-region", region, "-resident", resident, "-profile", profile,
}

// fakeInfo は、stat が返す file か directory。
type fakeInfo struct{ dir bool }

func (i fakeInfo) Name() string { return "x" }
func (i fakeInfo) Size() int64  { return 0 }
func (i fakeInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir
	}

	return 0
}
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.dir }
func (i fakeInfo) Sys() any           { return nil }

// harness は、子の起動を記録し、段ごとの応答を返す。
type harness struct {
	environ []string
	decl    string
	steps   string
	// stepCode と stepErr は、段の名前（子の最初の引数。destroy は destroy-<expect>）ごとの終了コードと起動の失敗。
	stepCode map[string]int
	stepErr  map[string]bool
	project  string
	files    map[string]bool // path → directory か
	readErr  bool
	getwdErr bool
	calls    []child
	out      bytes.Buffer
}

func newHarness(decl, steps string) *harness {
	return &harness{
		environ: []string{"PATH=/bin", "HOME=/h", "GITHUB_RUN_ID=9", "CI_ACCOUNT_ID=" + account},
		decl:    decl, steps: steps, stepCode: map[string]int{}, stepErr: map[string]bool{}, project: thisRun + "\n",
		files: map[string]bool{
			bin + "/replica-test": false, bin + "/replica-probe-state-backend": false,
			sbDir + "replica": true, sbDir + "backend-write": true,
		},
	}
}

func stepName(args []string) string {
	if args[0] == "destroy" {
		return "destroy-" + args[len(args)-1]
	}

	return args[0]
}

func (h *harness) deps() deps {
	return deps{
		environ: h.environ,
		getwd: func() (string, error) {
			if h.getwdErr {
				return "", errors.New("読めない")
			}

			return repo, nil
		},
		readFile: func(path string) ([]byte, error) {
			if h.readErr || path != declPath {
				return nil, os.ErrNotExist
			}

			return []byte(h.decl), nil
		},
		stat: func(path string) (fs.FileInfo, error) {
			dir, ok := h.files[path]
			if !ok {
				return nil, os.ErrNotExist
			}

			return fakeInfo{dir: dir}, nil
		},
		exec: func(c child) ([]byte, int, error) {
			h.calls = append(h.calls, c)

			name := stepName(c.args)
			if h.stepErr[name] {
				return nil, 0, errors.New("起動できない")
			}

			switch name {
			case "steps":
				return []byte(h.steps), h.stepCode[name], nil
			case "project":
				return []byte(h.project), h.stepCode[name], nil
			}

			return nil, h.stepCode[name], nil
		},
		stdout: &h.out,
	}
}

func (h *harness) run(argv []string) int {
	return run(argv, h.deps())
}

// launched は、起動した子を「binary の名前 引数」の行で返す。
func (h *harness) launched() []string {
	lines := make([]string, 0, len(h.calls))
	for _, c := range h.calls {
		lines = append(lines, filepath.Base(c.path)+" "+strings.Join(c.args, " "))
	}

	return lines
}

func Test_run(t *testing.T) {
	t.Parallel()

	common := " -decl " + declPath + " -run " + thisRun + " -work " + work

	t.Run("版を消す宣言では、宣言の段の順に、閉じた集合の引数で子を起動し、verdict の終了コードで終える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepCode["verdict"] = 1

		require.Equal(t, 1, h.run(validArgs))
		// 期待の列は Declaration.Steps から作らない（段の順の取り違えを、同じ関数の写しで見落とさない）。
		assert.Equal(t, []string{
			"replica-probe-state-backend steps",
			"replica-test project -decl " + declPath + " -work " + work,
			"replica-test apply" + common + " -region " + region + " -fixture " + sbDir + "replica -lock " + lock + " -role-arn " + roleARN,
			"replica-test present" + common + " -region " + region,
			"replica-test drift" + common + " -region " + region + " -fixture " + sbDir + "replica -role-arn " + roleARN,
			"replica-probe-state-backend backend-write" + common + " -fixture " + sbDir + "backend-write",
			"replica-probe-state-backend e2e" + common + " -region " + region,
			"replica-probe-state-backend deny" + common + " -region " + region + " -resident " + resident,
			"replica-test destroy" + common + " -region " + region + " -fixture " + sbDir + "replica -role-arn " + roleARN + " -expect not-empty",
			"replica-test empty-versions" + common + " -region " + region,
			"replica-test destroy" + common + " -region " + region + " -fixture " + sbDir + "replica -role-arn " + roleARN + " -expect clean",
			"replica-test residue" + common + " -region " + region,
			"replica-test verdict -decl " + declPath + " -work " + work,
		}, h.launched())
	})

	t.Run("destroy が clean だけの宣言では、版を消す2段を起動せず、後の段を最後の destroy と residue の間で起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(postDecl, postSteps)

		require.Equal(t, 0, h.run(validArgs))
		assert.Equal(t, []string{
			"replica-probe-state-backend steps",
			"replica-test project -decl " + declPath + " -work " + work,
			"replica-test apply" + common + " -region " + region + " -fixture " + sbDir + "replica -lock " + lock + " -role-arn " + roleARN,
			"replica-test present" + common + " -region " + region,
			"replica-test drift" + common + " -region " + region + " -fixture " + sbDir + "replica -role-arn " + roleARN,
			"replica-probe-state-backend e2e" + common + " -region " + region,
			"replica-test destroy" + common + " -region " + region + " -fixture " + sbDir + "replica -role-arn " + roleARN + " -expect clean",
			"replica-probe-state-backend after" + common + " -fixture " + sbDir + "replica",
			"replica-test residue" + common + " -region " + region,
			"replica-test verdict -decl " + declPath + " -work " + work,
		}, h.launched())
	})

	t.Run("子の環境から資格情報と CLI の引数の変数を外し、profile と IMDS を使わない指定を足す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.environ = append(h.environ, "AWS_ACCESS_KEY_ID=x", "AWS_PROFILE=other", "TF_VAR_project=y", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=z")

		h.run(validArgs)
		require.NotEmpty(t, h.calls)

		want := []string{
			"PATH=/bin", "HOME=/h", "GITHUB_RUN_ID=9", "CI_ACCOUNT_ID=" + account,
			"AWS_PROFILE=" + profile, "AWS_EC2_METADATA_DISABLED=true",
		}
		for _, c := range h.calls {
			assert.Equal(t, want, c.env, strings.Join(c.args, " "))
		}
	})

	t.Run("段が 1 や 2 で終わっても、後片付けと verdict まで起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepCode["apply"] = 2
		h.stepCode["e2e"] = 1
		h.stepCode["destroy-not-empty"] = 1
		h.stepCode["verdict"] = 2

		require.Equal(t, 2, h.run(validArgs))
		assert.Len(t, h.calls, 13)
		assert.Equal(t, "verdict", h.calls[len(h.calls)-1].args[0])
	})

	t.Run("段を起動できなければ、後の段と verdict まで起動し、verdict が 0 でも 2 で終える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepErr["deny"] = true

		require.Equal(t, 2, h.run(validArgs))
		assert.Len(t, h.calls, 13)
		assert.Contains(t, h.out.String(), "deny: ❌ 段を起動できませんでした")
	})

	t.Run("前提が無ければ、その行を出し、段を1つも起動せずに 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		delete(h.files, sbDir+"backend-write")

		require.Equal(t, 2, h.run(validArgs))
		assert.Equal(t, []string{"steps"}, firstArgs(h.calls))
		assert.Contains(t, h.out.String(), "段を1つも起動しません")
	})

	t.Run("verdict を起動できなければ 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepErr["verdict"] = true

		require.Equal(t, 2, h.run(validArgs))
		assert.Contains(t, h.out.String(), "verdict: ❌ 段を起動できませんでした")
	})

	for name, setup := range map[string]func(h *harness){
		"project が 1 で終わる":        func(h *harness) { h.stepCode["project"] = 1 },
		"project を起動できない":         func(h *harness) { h.stepErr["project"] = true },
		"project の出力が空":           func(h *harness) { h.project = "" },
		"project の出力が2行":          func(h *harness) { h.project = thisRun + "\n" + thisRun + "\n" },
		"project の出力が宣言の接頭辞の形でない": func(h *harness) { h.project = "itzz1a2b3c4d1\n" },
		"project の出力が改行のほかの空白を持つ": func(h *harness) { h.project = thisRun + " \n" },
	} {
		t.Run(name+"なら、後の段を起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			setup(h)

			require.Equal(t, 2, h.run(validArgs))
			assert.Equal(t, []string{"steps", "project"}, firstArgs(h.calls))
			assert.Contains(t, h.out.String(), "複製の project を受け取れない")
		})
	}
}

func firstArgs(calls []child) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.args[0])
	}

	return out
}

func Test_prepare(t *testing.T) {
	t.Parallel()

	t.Run("前提が揃えば、子の環境・role の ARN・段の登録を組み、段の登録のほかは起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)

		p, err := prepare(validArgs, h.deps())
		require.NoError(t, err)
		assert.Equal(t, roleARN, p.roleARN)
		assert.Equal(t, repo, p.root)
		assert.Equal(t, "state-backend", p.decl.Usecase)
		assert.Equal(t, []string{"backend-write", "deny", "e2e"}, slices.Sorted(maps.Keys(p.specs)))
		assert.Equal(t, []string{"steps"}, firstArgs(h.calls))
	})

	t.Run("引数の誤りは errUsage で、何も起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)

		_, err := prepare(validArgs[:4], h.deps())
		require.ErrorIs(t, err, errUsage)
		assert.Empty(t, h.calls)
	})

	for name, setup := range map[string]func(h *harness){
		"CI_ACCOUNT_ID が無い":         func(h *harness) { h.environ = h.environ[:3] },
		"CI_ACCOUNT_ID が12桁でない":     func(h *harness) { h.environ[3] = "CI_ACCOUNT_ID=11111111111" },
		"起動した directory を読めない":      func(h *harness) { h.getwdErr = true },
		"宣言を読めない":                   func(h *harness) { h.readErr = true },
		"宣言が形に当たらない":                func(h *harness) { h.decl = `{"usecase":"state-backend"}` },
		"driver の binary が無い":       func(h *harness) { delete(h.files, bin+"/replica-test") },
		"検証の中身の binary が無い":         func(h *harness) { delete(h.files, bin+"/replica-probe-state-backend") },
		"検証の中身の binary が directory": func(h *harness) { h.files[bin+"/replica-probe-state-backend"] = true },
		"driver の fixture が無い":      func(h *harness) { delete(h.files, sbDir+"replica") },
		"段の fixture が無い":            func(h *harness) { delete(h.files, sbDir+"backend-write") },
		"段の fixture が file":         func(h *harness) { h.files[sbDir+"backend-write"] = false },
	} {
		t.Run(name+"なら、段を1つも起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			setup(h)

			_, err := prepare(validArgs, h.deps())
			require.ErrorIs(t, err, errPrecond)
			assert.NotContains(t, firstArgs(h.calls), "project")
		})
	}

	for name, setup := range map[string]func(h *harness){
		"段の登録を出す目的が 2 で終わる": func(h *harness) { h.stepCode["steps"] = 2 },
		"段の登録を出す目的を起動できない":  func(h *harness) { h.stepErr["steps"] = true },
		"段の登録が JSON でない":    func(h *harness) { h.steps = "backend-write e2e deny" },
		"登録に宣言の段が欠ける":       func(h *harness) { h.steps = `{"steps":[{"name":"e2e","flags":["region"]},{"name":"deny","flags":[]}]}` },
		"登録に宣言に無い段が在る":      func(h *harness) { h.steps = strings.Replace(versionsSteps, `]}`, `,{"name":"x","flags":[]}]}`, 1) },
		"登録の fixture が形に当たらない": func(h *harness) {
			h.steps = strings.Replace(versionsSteps, `"fixture":"backend-write"`, `"fixture":"../x"`, 1)
		},
	} {
		t.Run(name+"なら、段の登録のほかは起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			setup(h)

			_, err := prepare(validArgs, h.deps())
			require.ErrorIs(t, err, errPrecond)
			assert.Equal(t, []string{"steps"}, firstArgs(h.calls))
		})
	}
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("すべての flag が形に当たれば読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs(validArgs)
		require.NoError(t, err)
		assert.Equal(t, options{decl: declPath, work: work, bin: bin, region: region, resident: resident, profile: profile}, o)
	})

	for i := 0; i < len(validArgs); i += 2 {
		t.Run(validArgs[i]+" が無ければ errUsage", func(t *testing.T) {
			t.Parallel()

			args := slices.Delete(slices.Clone(validArgs), i, i+2)

			_, err := parseArgs(args)
			require.ErrorIs(t, err, errUsage)
		})
	}

	for name, c := range map[string]struct{ flag, value string }{
		"相対の -work": {"-work", "tmp/test"},
		"-region がリージョンの形でない": {"-region", "tokyo"},
		"-resident が形の外":      {"-resident", "Tabp"},
		"-profile が形の外":       {"-profile", "tabp sandbox"},
		"-profile が - で終わる":   {"-profile", "tabp-"},
		"空の -decl":            {"-decl", ""},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			args := slices.Clone(validArgs)
			args[slices.Index(args, c.flag)+1] = c.value

			_, err := parseArgs(args)
			require.ErrorIs(t, err, errUsage)
		})
	}

	t.Run("知らない flag と、flag の後ろの語は errUsage", func(t *testing.T) {
		t.Parallel()

		_, err := parseArgs(append(slices.Clone(validArgs), "-fixture", "/x"))
		require.ErrorIs(t, err, errUsage)

		_, err = parseArgs(append(slices.Clone(validArgs), "extra"))
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("引数の誤りでは段を1つも起動せずに 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)

		require.Equal(t, 2, h.run(validArgs[:4]))
		assert.Empty(t, h.calls)
	})
}

func Test_childEnv(t *testing.T) {
	t.Parallel()

	got := childEnv([]string{"AWS_REGION=x", "HOME=/h", "TF_LOG=trace"}, profile)
	assert.Equal(t, []string{"HOME=/h", "AWS_PROFILE=" + profile, "AWS_EC2_METADATA_DISABLED=true"}, got)
}

func Test_lookup(t *testing.T) {
	t.Parallel()

	environ := []string{"A=1", "CI_ACCOUNT_ID=2=3", "CI_ACCOUNT_ID_X=4", "B"}

	assert.Equal(t, "2=3", lookup(environ, "CI_ACCOUNT_ID"))
	assert.Empty(t, lookup(environ, "B"))
	assert.Empty(t, lookup(environ, "C"))
}

func Test_hostExec(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	script := func(name, body string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700)) //nolint:gosec // テストの子の script。

		return path
	}

	t.Run("capture では stdout を返し、終了コードを返す", func(t *testing.T) {
		t.Parallel()

		out, code, err := hostExec(child{path: script("ok", "echo \"$X\"\nexit 1\n"), env: []string{"X=y"}, capture: true})
		require.NoError(t, err)
		assert.Equal(t, "y\n", string(out))
		assert.Equal(t, 1, code)
	})

	t.Run("起動できなければ errLaunch", func(t *testing.T) {
		t.Parallel()

		_, _, err := hostExec(child{path: filepath.Join(dir, "missing")})
		require.ErrorIs(t, err, errLaunch)
	})

	t.Run("シグナルで終われば errLaunch", func(t *testing.T) {
		t.Parallel()

		_, _, err := hostExec(child{path: script("killed", "kill -9 $$\n")})
		require.ErrorIs(t, err, errLaunch)
	})
}

func testPlan(t *testing.T) plan {
	t.Helper()

	p, err := prepare(validArgs, newHarness(versionsDecl, versionsSteps).deps())
	require.NoError(t, err)

	return p
}

func Test_plan_binary(t *testing.T) {
	t.Parallel()

	assert.Equal(t, bin+"/replica-test", testPlan(t).binary("replica-test"))
}

func Test_plan_integration(t *testing.T) {
	t.Parallel()

	assert.Equal(t, sbDir+"replica", testPlan(t).integration("replica"))
}

func Test_plan_loadSpecs(t *testing.T) {
	t.Parallel()

	t.Run("登録を名前で引けるように持ち、段の登録の目的を、子の環境で1回だけ起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(postDecl, postSteps)
		p := testPlan(t)
		p.decl.Probes, p.decl.PostProbes = []string{"e2e"}, []string{"after"}

		require.NoError(t, p.loadSpecs(h.deps()))
		assert.Equal(t, "replica", p.specs["after"].Fixture)
		require.Len(t, h.calls, 1)
		assert.True(t, h.calls[0].capture)
		assert.Equal(t, p.env, h.calls[0].env)
	})

	t.Run("登録と宣言の段の集合が違えば errPrecond", func(t *testing.T) {
		t.Parallel()

		p := testPlan(t)
		p.decl.PostProbes = []string{"after"}

		require.ErrorIs(t, p.loadSpecs(newHarness(versionsDecl, versionsSteps).deps()), errPrecond)
	})
}

func Test_plan_fixtureDirs(t *testing.T) {
	t.Parallel()

	t.Run("driver の fixture と段の fixture を、重なりなく返す", func(t *testing.T) {
		t.Parallel()

		p := testPlan(t)
		p.specs["again"] = specOf("again", "replica")

		assert.Equal(t, []string{sbDir + "backend-write", sbDir + "replica"}, p.fixtureDirs())
	})
}

func specOf(name, fixture string) replica.StepSpec {
	return replica.StepSpec{Name: name, Flags: []string{"fixture"}, Fixture: fixture}
}

func Test_plan_project(t *testing.T) {
	t.Parallel()

	t.Run("末尾の改行を外した複製の project を返し、子の環境で出力を受けて起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)

		got, err := testPlan(t).project(h.deps())
		require.NoError(t, err)
		assert.Equal(t, thisRun, got)
		require.Len(t, h.calls, 1)
		assert.True(t, h.calls[0].capture)
	})

	t.Run("改行の無い出力も受ける", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.project = thisRun

		got, err := testPlan(t).project(h.deps())
		require.NoError(t, err)
		assert.Equal(t, thisRun, got)
	})
}

func Test_plan_stepArgs(t *testing.T) {
	t.Parallel()

	p := testPlan(t)
	common := []string{"-decl", declPath, "-run", thisRun, "-work", work}

	t.Run("driver の段は driver を、検証の中身の段は usecase の binary を起動する", func(t *testing.T) {
		t.Parallel()

		path, args := p.stepArgs("residue", thisRun)
		assert.Equal(t, bin+"/replica-test", path)
		assert.Equal(t, slices.Concat([]string{"residue"}, common, []string{"-region", region}), args)

		path, args = p.stepArgs("deny", thisRun)
		assert.Equal(t, bin+"/replica-probe-state-backend", path)
		assert.Equal(t, slices.Concat([]string{"deny"}, common, []string{"-region", region, "-resident", resident}), args)
	})

	t.Run("登録の flag の順に、登録した flag だけを渡す", func(t *testing.T) {
		t.Parallel()

		q := testPlan(t)
		q.specs["deny"] = replica.StepSpec{Name: "deny", Flags: []string{"resident", "region"}}

		_, args := q.stepArgs("deny", thisRun)
		assert.Equal(t, slices.Concat([]string{"deny"}, common, []string{"-resident", resident, "-region", region}), args)
	})
}
