package main

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	repo     = "/repo"
	bin      = "/opt/bin"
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
	driverB = bin + "/replica-test"
	probeB  = bin + "/replica-probe-state-backend"
)

// versionsDecl は、版を消す destroy の3段を持つ宣言。
const versionsDecl = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-tfstate","output":"state_bucket_name"}],"delete":"nuke"}},
"residue":[],"probes":["backend-write","e2e","deny"],"destroy":["not-empty","empty-versions","clean"]}`

const postDecl = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-tfstate","output":"state_bucket_name"}],"delete":"none"}},
"residue":[],"probes":["e2e"],"post_probes":["after"],"destroy":["clean"]}`

const versionsSteps = `{"steps":[{"name":"backend-write","flags":["fixture"],"fixture":"backend-write"},` +
	`{"name":"deny","flags":["region","resident"]},{"name":"e2e","flags":["region"]}]}`

const postSteps = `{"steps":[{"name":"after","when":"post","flags":["fixture"],"fixture":"replica"},{"name":"e2e","flags":["region"]}]}`

// extraStep は、宣言に無い段を、JSON として読める形で1つ足した段の登録。
var extraStep = strings.Replace(versionsSteps, `]}]}`, `]},{"name":"x","flags":[]}]}`, 1)

var validArgs = []string{
	"-usecase", "state-backend", "-work", work, "-bin", bin, "-region", region, "-resident", resident, "-profile", profile,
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

type call struct {
	path string
	args []string
}

// harness は、子の起動を記録し、段ごとの応答を返す。
type harness struct {
	environ []string
	decls   map[string]string // 宣言の path → 中身
	steps   string
	// stepCode と stepErr は、段の名前（子の最初の引数。destroy は destroy-<expect>）ごとの終了コードと起動の失敗。
	stepCode map[string]int
	stepErr  map[string]bool
	project  string
	files    map[string]bool // path → directory か
	getwdErr bool
	calls    []child
	out      bytes.Buffer
}

func newHarness(decl, steps string) *harness {
	return &harness{
		environ: []string{"PATH=/bin", "HOME=/h", "GITHUB_RUN_ID=9", "CI_ACCOUNT_ID=" + account},
		decls:   map[string]string{declPath: decl}, steps: steps,
		stepCode: map[string]int{}, stepErr: map[string]bool{}, project: thisRun + "\n",
		files: map[string]bool{driverB: false, probeB: false, sbDir + "replica": true, sbDir + "backend-write": true},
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
			decl, ok := h.decls[path]
			if !ok {
				return nil, os.ErrNotExist
			}

			return []byte(decl), nil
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

func (h *harness) launched() []call {
	var out []call
	for _, c := range h.calls {
		out = append(out, call{c.path, c.args})
	}

	return out
}

// 期待の列は Declaration.Steps から作らない（段の順の取り違えを、同じ関数の写しで見落とさない）。
var (
	common     = []string{"-decl", declPath, "-run", thisRun, "-work", work}
	withRegion = slices.Concat(common, []string{"-region", region})

	listCall    = call{probeB, []string{"steps"}}
	projectCall = call{driverB, []string{"project", "-decl", declPath, "-work", work}}
	applyCall   = call{driverB, slices.Concat([]string{"apply"}, withRegion,
		[]string{"-fixture", sbDir + "replica", "-lock", lock, "-role-arn", roleARN})}
	presentCall = call{driverB, slices.Concat([]string{"present"}, withRegion)}
	driftCall   = call{driverB, slices.Concat([]string{"drift"}, withRegion, []string{"-fixture", sbDir + "replica", "-role-arn", roleARN})}
	bwCall      = call{probeB, slices.Concat([]string{"backend-write"}, common, []string{"-fixture", sbDir + "backend-write"})}
	e2eCall     = call{probeB, slices.Concat([]string{"e2e"}, withRegion)}
	denyCall    = call{probeB, slices.Concat([]string{"deny"}, withRegion, []string{"-resident", resident})}
	notEmpty    = call{driverB, slices.Concat([]string{"destroy"}, withRegion,
		[]string{"-fixture", sbDir + "replica", "-role-arn", roleARN, "-expect", "not-empty"})}
	emptyVers = call{driverB, slices.Concat([]string{"empty-versions"}, withRegion)}
	clean     = call{driverB, slices.Concat([]string{"destroy"}, withRegion,
		[]string{"-fixture", sbDir + "replica", "-role-arn", roleARN, "-expect", "clean"})}
	residueCall = call{driverB, slices.Concat([]string{"residue"}, withRegion)}
	verdictCall = call{driverB, []string{"verdict", "-decl", declPath, "-work", work}}

	versionsCalls = []call{
		listCall, projectCall, applyCall, presentCall, driftCall, bwCall, e2eCall, denyCall,
		notEmpty, emptyVers, clean, residueCall, verdictCall,
	}
)

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("版を消す宣言では、宣言の段の順に、閉じた集合の引数で子を起動し、verdict の終了コードで終える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepCode["verdict"] = 1

		require.Equal(t, 1, h.run(validArgs))
		assert.Equal(t, versionsCalls, h.launched())
		assert.Empty(t, h.out.String())
	})

	t.Run("destroy が clean だけの宣言では、版を消す2段を起動せず、後の段を最後の destroy と residue の間で起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(postDecl, postSteps)

		require.Equal(t, 0, h.run(validArgs))
		assert.Equal(t, []call{
			listCall, projectCall, applyCall, presentCall, driftCall, e2eCall, clean,
			{probeB, slices.Concat([]string{"after"}, common, []string{"-fixture", sbDir + "replica"})},
			residueCall, verdictCall,
		}, h.launched())
	})

	// 作る前の段（pre_probes）は apply の前に起動し、0 で終わらなければ、何も作らずに verdict へ進む。
	preDecl := strings.Replace(postDecl, `"probes":["e2e"],`, `"pre_probes":["before"],"probes":["e2e"],`, 1)
	preSteps := strings.Replace(postSteps, `{"steps":[`, `{"steps":[{"name":"before","when":"pre","flags":["region"]},`, 1)
	beforeCall := call{probeB, slices.Concat([]string{"before"}, common, []string{"-region", region})}

	t.Run("作る前の段が 0 で終われば、apply の前に起動し、残りの段を順に起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(preDecl, preSteps)

		require.Equal(t, 0, h.run(validArgs))
		assert.Equal(t, []call{
			listCall, projectCall, beforeCall, applyCall, presentCall, driftCall, e2eCall, clean,
			{probeB, slices.Concat([]string{"after"}, common, []string{"-fixture", sbDir + "replica"})},
			residueCall, verdictCall,
		}, h.launched())
	})

	// 作る前の段を apply の後の区分で登録した binary は、宣言と区分が違うので、段を1つも起動しない。
	for name, steps := range map[string]string{
		"作る前の段を区分なしで登録":        strings.Replace(preSteps, `"when":"pre",`, "", 1),
		"作る前の段を destroy の後で登録": strings.Replace(preSteps, `"when":"pre"`, `"when":"post"`, 1),
		"destroy の後の段を区分なしで登録": strings.Replace(preSteps, `"when":"post",`, "", 1),
	} {
		t.Run(name+"した binary なら、段を1つも起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(preDecl, steps)

			require.Equal(t, 2, h.run(validArgs))
			assert.Equal(t, []call{listCall}, h.launched())
			assert.Contains(t, h.out.String(), "名前か区分で違う")
		})
	}

	for name, setup := range map[string]func(h *harness){
		"1 で終わる": func(h *harness) { h.stepCode["before"] = 1 },
		"2 で終わる": func(h *harness) { h.stepCode["before"] = 2 },
		"起動できない": func(h *harness) { h.stepErr["before"] = true },
	} {
		t.Run("作る前の段が"+name+"なら、apply から後を起動せずに verdict の終了コードで終える", func(t *testing.T) {
			t.Parallel()

			h := newHarness(preDecl, preSteps)
			setup(h)
			h.stepCode["verdict"] = 1

			code := h.run(validArgs)
			assert.NotZero(t, code)
			assert.Equal(t, []call{listCall, projectCall, beforeCall, verdictCall}, h.launched())
			assert.Contains(t, h.out.String(), "❌ 作る前の確かめ（before）が通らないので、apply から後の段を起動しません")
		})
	}

	// 2段の作る前の段は、どちらが通らなくても、apply から後を起動しない。
	twoPreDecl := strings.Replace(preDecl, `"pre_probes":["before"]`, `"pre_probes":["before","check"]`, 1)
	twoPreSteps := strings.Replace(preSteps, `{"steps":[`, `{"steps":[{"name":"check","when":"pre","flags":["region"]},`, 1)
	checkCall := call{probeB, slices.Concat([]string{"check"}, common, []string{"-region", region})}

	for name, setup := range map[string]func(h *harness){
		"1 で終わる": func(h *harness) { h.stepCode["check"] = 1 },
		"2 で終わる": func(h *harness) { h.stepCode["check"] = 2 },
		"起動できない": func(h *harness) { h.stepErr["check"] = true },
	} {
		t.Run("作る前の2段目が"+name+"なら、1段目が通っても apply から後を起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(twoPreDecl, twoPreSteps)
			setup(h)
			h.stepCode["verdict"] = 1

			assert.NotZero(t, h.run(validArgs))
			assert.Equal(t, []call{listCall, projectCall, beforeCall, checkCall, verdictCall}, h.launched())
			assert.Contains(t, h.out.String(), "❌ 作る前の確かめ（check）が通らないので、apply から後の段を起動しません")
		})
	}

	// 止まった後の終了コード: 子が起動して 0 でなく終われば verdict の値、起動できなければ 2。
	for name, c := range map[string]struct {
		setup func(h *harness)
		want  int
	}{
		"作る前の段が 2 で終わり、verdict が 1": {func(h *harness) { h.stepCode["before"] = 2 }, 1},
		"作る前の段を起動できず、verdict が 1":   {func(h *harness) { h.stepErr["before"] = true }, 2},
	} {
		t.Run(name+"なら、終了コードは "+strconv.Itoa(c.want), func(t *testing.T) {
			t.Parallel()

			h := newHarness(preDecl, preSteps)
			c.setup(h)
			h.stepCode["verdict"] = 1

			assert.Equal(t, c.want, h.run(validArgs))
		})
	}

	t.Run("別の usecase では、その usecase の binary・fixture・lock を使い、相対の -bin を起動した directory から絶対にする", func(t *testing.T) {
		t.Parallel()

		const (
			otherPath = "scripts/replica-test/expected/other-uc.json"
			otherDecl = `{"usecase":"other-uc","name_prefix":"itzz","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-other","output":"bucket_name"}],"delete":"none"}},
"residue":[],"probes":["check"],"destroy":["clean"]}`
			d = "/repo/tmp/bin/replica-test"
			p = "/repo/tmp/bin/replica-probe-other-uc"
			f = "/repo/usecases/other-uc/tests/integration/"
		)

		h := newHarness(otherDecl, `{"steps":[{"name":"check","flags":["fixture","resident"],"fixture":"probe-fixture"}]}`)
		h.decls = map[string]string{otherPath: otherDecl}
		h.project = "itzz1a2b3c4d1\n"
		h.files = map[string]bool{d: false, p: false, f + "replica": true, f + "probe-fixture": true}

		args := slices.Clone(validArgs)
		args[1], args[5] = "other-uc", "tmp/bin"

		require.Equal(t, 0, h.run(args))

		c := []string{"-decl", otherPath, "-run", "itzz1a2b3c4d1", "-work", work}
		assert.Equal(t, []call{
			{p, []string{"steps"}},
			{d, []string{"project", "-decl", otherPath, "-work", work}},
			{d, slices.Concat([]string{"apply"}, c, []string{"-region", region, "-fixture", f + "replica",
				"-lock", "/repo/usecases/other-uc/reference/.terraform.lock.hcl", "-role-arn", roleARN})},
			{d, slices.Concat([]string{"present"}, c, []string{"-region", region})},
			{d, slices.Concat([]string{"drift"}, c, []string{"-region", region, "-fixture", f + "replica", "-role-arn", roleARN})},
			{p, slices.Concat([]string{"check"}, c, []string{"-fixture", f + "probe-fixture", "-resident", resident})},
			{d, slices.Concat([]string{"destroy"}, c, []string{"-region", region, "-fixture", f + "replica", "-role-arn", roleARN, "-expect", "clean"})},
			{d, slices.Concat([]string{"residue"}, c, []string{"-region", region})},
			{d, []string{"verdict", "-decl", otherPath, "-work", work}},
		}, h.launched())
	})

	t.Run("子の環境から資格情報と CLI の引数の変数を外し、profile と IMDS を使わない指定を足す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.environ = append(h.environ, "AWS_ACCESS_KEY_ID=x", "AWS_PROFILE=other", "TF_VAR_project=y", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=z")

		h.run(validArgs)
		require.Len(t, h.calls, len(versionsCalls))

		want := []string{
			"PATH=/bin", "HOME=/h", "GITHUB_RUN_ID=9", "CI_ACCOUNT_ID=" + account,
			"AWS_PROFILE=" + profile, "AWS_EC2_METADATA_DISABLED=true",
		}
		for _, c := range h.calls {
			assert.Equal(t, want, c.env, strings.Join(c.args, " "))
		}
	})

	for name, c := range map[string]struct {
		codes map[string]int
		want  int
	}{
		"途中の段が 2 でも verdict が 0 なら 0":                 {map[string]int{"apply": 2, "e2e": 1}, 0},
		"途中の段が 2 で verdict が 1 なら 1":                  {map[string]int{"apply": 2, "verdict": 1}, 1},
		"どの段も 0 で verdict が 2 なら 2":                   {map[string]int{"verdict": 2}, 2},
		"後片付けの段が落ちても、残りの段と verdict まで起動して verdict の値": {map[string]int{"destroy-not-empty": 1, "residue": 2, "verdict": 1}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			h.stepCode = c.codes

			require.Equal(t, c.want, h.run(validArgs))
			assert.Equal(t, versionsCalls, h.launched())
		})
	}

	for name, verdict := range map[string]int{"0": 0, "1": 1} {
		t.Run("段を起動できなければ、後の段と verdict まで起動し、verdict が "+name+" でも 2 で終える", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			h.stepErr["deny"] = true
			h.stepCode["verdict"] = verdict

			require.Equal(t, 2, h.run(validArgs))
			assert.Equal(t, versionsCalls, h.launched())
			assert.Equal(t, "deny: ❌ 段を起動できませんでした\n", h.out.String())
		})
	}

	t.Run("verdict を起動できなければ、すべての段を起動したうえで 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.stepErr["verdict"] = true

		require.Equal(t, 2, h.run(validArgs))
		assert.Equal(t, versionsCalls, h.launched())
		assert.Equal(t, "verdict: ❌ 段を起動できませんでした\n", h.out.String())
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
			assert.Equal(t, []call{listCall, projectCall}, h.launched())
			assert.Equal(t, errProject.Error()+"\n", h.out.String())
		})
	}

	// 前提が無いときは、段を1つも起動しない。宣言を読んだ後の前提は、段の登録の起動の前か後かで、起動の列が違う。
	for name, c := range map[string]struct {
		setup func(h *harness)
		args  []string
		want  []call
	}{
		"引数が足りない":                          {func(*harness) {}, validArgs[:4], nil},
		"CI_ACCOUNT_ID が無い":                {func(h *harness) { h.environ = h.environ[:3] }, validArgs, nil},
		"宣言を読めない":                          {func(h *harness) { h.decls = nil }, validArgs, nil},
		"driver の binary が無い":              {func(h *harness) { delete(h.files, driverB) }, validArgs, nil},
		"段の登録を出す目的が 2 で終わる":                {func(h *harness) { h.stepCode["steps"] = 2 }, validArgs, []call{listCall}},
		"登録に宣言に無い段が在る":                     {func(h *harness) { h.steps = extraStep }, validArgs, []call{listCall}},
		"登録の段の数は同じで、1つの名前が違う":              {func(h *harness) { h.steps = strings.Replace(versionsSteps, `"name":"deny"`, `"name":"denny"`, 1) }, validArgs, []call{listCall}},
		"driver の fixture の directory が無い": {func(h *harness) { delete(h.files, sbDir+"replica") }, validArgs, []call{listCall}},
	} {
		t.Run(name+"なら、その行を出し、段を1つも起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			c.setup(h)

			require.Equal(t, 2, h.run(c.args))
			assert.Equal(t, c.want, h.launched())
			assert.NotEmpty(t, h.out.String())
		})
	}

	t.Run("前提の失敗の行が識別子の形を含めば、伏せて出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, `{"steps":[{"name":"backend-write","flags":["fixture"],"fixture":"fx-123456789012"},`+
			`{"name":"deny","flags":["region","resident"]},{"name":"e2e","flags":["region"]}]}`)

		require.Equal(t, 2, h.run(validArgs))
		assert.Equal(t, replica.Withheld+"\n"+errPrecond.Error()+"\n", h.out.String())
	})
}

func Test_publish(t *testing.T) {
	t.Parallel()

	t.Run("公開できる文はそのまま1行で書く", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		publish(&out, errLaunch, thisRun)
		assert.Equal(t, errLaunch.Error()+"\n", out.String())
	})

	t.Run("複製の project を含む文は伏せる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		publish(&out, errors.New("x "+thisRun), thisRun)
		assert.Equal(t, replica.Withheld+"\n", out.String())
	})

	t.Run("伏せた文が入口の失敗の種類に当たれば、その固定の文を続ける", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		publish(&out, xerrors.Wrap(errLaunch, thisRun), thisRun)
		assert.Equal(t, replica.Withheld+"\n"+errLaunch.Error()+"\n", out.String())
	})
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
		assert.Equal(t, []call{listCall}, h.launched())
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
		"宣言を読めない":                   func(h *harness) { h.decls = nil },
		"宣言が形に当たらない":                func(h *harness) { h.decls[declPath] = `{"usecase":"state-backend"}` },
		"driver の binary が無い":       func(h *harness) { delete(h.files, driverB) },
		"検証の中身の binary が無い":         func(h *harness) { delete(h.files, probeB) },
		"検証の中身の binary が directory": func(h *harness) { h.files[probeB] = true },
		"-resident が複製の接頭辞で始まる": func(h *harness) {
			h.decls[declPath] = strings.Replace(versionsDecl, `"name_prefix":"itsb"`, `"name_prefix":"tab"`, 1)
		},
	} {
		t.Run(name+"なら errPrecond で、何も起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			setup(h)

			_, err := prepare(validArgs, h.deps())
			require.ErrorIs(t, err, errPrecond)
			assert.Empty(t, h.calls)
		})
	}

	t.Run("宣言の usecase が -usecase と違えば、ほかの前提が揃っていても、その理由の errPrecond で、何も起動しない", func(t *testing.T) {
		t.Parallel()

		const ae = "/repo/usecases/audit-evidence/tests/integration/"

		h := newHarness(versionsDecl, versionsSteps)
		h.decls[declPath] = strings.Replace(versionsDecl, `"usecase":"state-backend"`, `"usecase":"audit-evidence"`, 1)
		h.files[bin+"/replica-probe-audit-evidence"] = false
		h.files[ae+"replica"] = true
		h.files[ae+"backend-write"] = true

		_, err := prepare(validArgs, h.deps())
		require.ErrorIs(t, err, errPrecond)
		assert.Contains(t, err.Error(), "宣言の usecase が -usecase と違う")
		assert.Empty(t, h.calls)
	})

	t.Run("account-baseline の宣言は、Config の専用の検証の role の profile で前提を通る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)
		h.decls["scripts/replica-test/expected/account-baseline.json"] = strings.Replace(versionsDecl, `"usecase":"state-backend"`, `"usecase":"account-baseline"`, 1)
		h.files["/repo/usecases/account-baseline/tests/integration/replica"] = true
		h.files["/repo/usecases/account-baseline/tests/integration/backend-write"] = true
		h.files[bin+"/replica-probe-account-baseline"] = false
		args := slices.Clone(validArgs)
		args[slices.Index(args, "-usecase")+1] = "account-baseline"
		args[slices.Index(args, "-profile")+1] = "tabp-sandbox-ci-integration-config"

		p, err := prepare(args, h.deps())
		require.NoError(t, err)
		assert.Equal(t, "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-config", p.roleARN)

		args[slices.Index(args, "-profile")+1] = profile

		_, err = prepare(args, h.deps())
		require.ErrorIs(t, err, errPrecond, "汎用の検証の role は受けない")
	})

	// account-baseline の Config は専用の role（integration-config）で、ほかの usecase はその role を取らない。
	for name, profile := range map[string]string{
		"掃除の role": "tabp-sandbox-ci-cleanup",
		"ほかの usecase に割り当てた検証の role": "tabp-sandbox-ci-integration-config",
	} {
		t.Run("profile から組む role の ARN が、宣言の usecase の検証の role でなく"+name+"なら、errPrecond で、何も起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			args := slices.Clone(validArgs)
			args[slices.Index(args, "-profile")+1] = profile

			_, err := prepare(args, h.deps())
			require.ErrorIs(t, err, errPrecond)
			assert.Contains(t, err.Error(), "-profile から組む role の ARN が、検証の role の形でない")
			assert.Empty(t, h.calls)
		})
	}

	for name, setup := range map[string]func(h *harness){
		"段の登録を出す目的が 2 で終わる":    func(h *harness) { h.stepCode["steps"] = 2 },
		"段の登録を出す目的を起動できない":     func(h *harness) { h.stepErr["steps"] = true },
		"段の登録が JSON でない":       func(h *harness) { h.steps = "backend-write e2e deny" },
		"段の登録の JSON の後ろに続きが在る": func(h *harness) { h.steps = versionsSteps + "}" },
		"段の登録が0件":              func(h *harness) { h.steps = `{"steps":[]}` },
		"登録に宣言の段が欠ける":          func(h *harness) { h.steps = `{"steps":[{"name":"e2e","flags":["region"]},{"name":"deny","flags":[]}]}` },
		"登録に宣言に無い段が在る":         func(h *harness) { h.steps = extraStep },
		"登録の段の数は同じで、1つの名前が違う":  func(h *harness) { h.steps = strings.Replace(versionsSteps, `"name":"deny"`, `"name":"denny"`, 1) },
		"登録の fixture が形に当たらない": func(h *harness) {
			h.steps = strings.Replace(versionsSteps, `"fixture":"backend-write"`, `"fixture":"../x"`, 1)
		},
		"driver の fixture が無い": func(h *harness) { delete(h.files, sbDir+"replica") },
		"段の fixture が無い":       func(h *harness) { delete(h.files, sbDir+"backend-write") },
		"段の fixture が file":    func(h *harness) { h.files[sbDir+"backend-write"] = false },
	} {
		t.Run(name+"なら errPrecond で、段の登録のほかは起動しない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(versionsDecl, versionsSteps)
			setup(h)

			_, err := prepare(validArgs, h.deps())
			require.ErrorIs(t, err, errPrecond)
			assert.Equal(t, []call{listCall}, h.launched())
		})
	}

	t.Run("宣言に無い段を足した登録は、JSON としては読める（拒むのは集合の比較）", func(t *testing.T) {
		t.Parallel()

		got, err := replica.ParseSteps([]byte(extraStep))
		require.NoError(t, err)
		assert.Len(t, got, 4)
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("すべての flag が形に当たれば読み、宣言の path を usecase から導く", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs(validArgs)
		require.NoError(t, err)
		assert.Equal(t, options{
			usecase: "state-backend", decl: declPath, work: work, bin: bin, region: region, resident: resident, profile: profile,
		}, o)
	})

	for i := 0; i < len(validArgs); i += 2 {
		t.Run(validArgs[i]+" が無ければ errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseArgs(slices.Delete(slices.Clone(validArgs), i, i+2))
			require.ErrorIs(t, err, errUsage)
		})
	}

	for name, c := range map[string]struct{ flag, value string }{
		"-usecase が path を含む": {"-usecase", "../state-backend"},
		"-usecase が大文字":       {"-usecase", "State-backend"},
		"空の -usecase":         {"-usecase", ""},
		"-usecase が65字":       {"-usecase", "a" + strings.Repeat("b", 64)},
		"相対の -work":           {"-work", "tmp/test"},
		"-region がリージョンの形でない": {"-region", "tokyo"},
		"-resident が形の外":      {"-resident", "Tabp"},
		"-profile が形の外":       {"-profile", "tabp sandbox"},
		"-profile が - で終わる":   {"-profile", "tabp-"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			args := slices.Clone(validArgs)
			args[slices.Index(args, c.flag)+1] = c.value

			_, err := parseArgs(args)
			require.ErrorIs(t, err, errUsage)
		})
	}

	t.Run("-usecase は64字まで受ける", func(t *testing.T) {
		t.Parallel()

		args := slices.Clone(validArgs)
		args[1] = "a" + strings.Repeat("b", 63)

		_, err := parseArgs(args)
		require.NoError(t, err)
	})

	t.Run("知らない flag（置き換える前の -decl を含む）と、flag の後ろの語は errUsage", func(t *testing.T) {
		t.Parallel()

		_, err := parseArgs(append(slices.Clone(validArgs), "-decl", declPath))
		require.ErrorIs(t, err, errUsage)

		_, err = parseArgs(append(slices.Clone(validArgs), "extra"))
		require.ErrorIs(t, err, errUsage)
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

// Test_hostExec は、親の環境に資格情報の変数を置くので、並行に走らせない（t.Setenv は t.Parallel と両立しない）。
//
//nolint:paralleltest // t.Setenv を使う。
func Test_hostExec(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_SECRET_ACCESS_KEY", "parent-only")

	t.Run("子へ、渡した引数（空白を含む）と、渡した環境だけを渡し、stdout と終了コードを返す", func(t *testing.T) {
		path := filepath.Join(dir, "echo")
		fakeexec.Write(t, path, "#!/bin/sh\nprintf '%s\\n' \"$#\" \"$1\" \"$2\" \"X=$X\" \"KEY=${AWS_SECRET_ACCESS_KEY:-none}\"\nexit 3\n", 0o700)

		out, code, err := hostExec(child{path: path, args: []string{"a b", "-c"}, env: []string{"X=y"}, capture: true})
		require.NoError(t, err)
		assert.Equal(t, "2\na b\n-c\nX=y\nKEY=none\n", string(out))
		assert.Equal(t, 3, code)
	})

	t.Run("起動できなければ errLaunch", func(t *testing.T) {
		_, _, err := hostExec(child{path: filepath.Join(dir, "missing")})
		require.ErrorIs(t, err, errLaunch)
	})

	t.Run("子が起動した後にシグナルで終われば errLaunch", func(t *testing.T) {
		path := filepath.Join(dir, "killed")
		mark := filepath.Join(dir, "started")
		fakeexec.Write(t, path, "#!/bin/sh\n: > \""+mark+"\"\nkill -9 $$\n", 0o700)

		_, _, err := hostExec(child{path: path})
		require.ErrorIs(t, err, errLaunch)
		assert.FileExists(t, mark)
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

	assert.Equal(t, driverB, testPlan(t).binary("replica-test"))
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
		assert.Equal(t, []call{listCall}, h.launched())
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

	p := testPlan(t)
	p.specs["again"] = replica.StepSpec{Name: "again", Flags: []string{"fixture"}, Fixture: "replica"}

	assert.Equal(t, []string{sbDir + "backend-write", sbDir + "replica"}, p.fixtureDirs())
}

func Test_plan_project(t *testing.T) {
	t.Parallel()

	t.Run("末尾の改行を外した複製の project を返し、子の環境で出力を受けて起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(versionsDecl, versionsSteps)

		got, err := testPlan(t).project(h.deps())
		require.NoError(t, err)
		assert.Equal(t, thisRun, got)
		assert.Equal(t, []call{projectCall}, h.launched())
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

	t.Run("driver の段は driver を、検証の中身の段は usecase の binary を起動する", func(t *testing.T) {
		t.Parallel()

		path, args := p.stepArgs("residue", thisRun)
		assert.Equal(t, residueCall, call{path, args})

		path, args = p.stepArgs("deny", thisRun)
		assert.Equal(t, denyCall, call{path, args})
	})

	t.Run("登録の flag の順に、登録した flag だけを渡す", func(t *testing.T) {
		t.Parallel()

		q := testPlan(t)
		q.specs["deny"] = replica.StepSpec{Name: "deny", Flags: []string{"resident", "region"}}

		_, args := q.stepArgs("deny", thisRun)
		assert.Equal(t, slices.Concat([]string{"deny"}, common, []string{"-resident", resident, "-region", region}), args)
	})
}
