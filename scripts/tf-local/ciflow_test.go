package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"html"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"terraform-aws-boilerplate/scripts/lib/bootstrapclose"
	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/checksdecl"
	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/policyresult"
	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/requiredchecks"
	"terraform-aws-boilerplate/scripts/lib/tfoutput"
	"terraform-aws-boilerplate/scripts/lib/toolrun"
	"terraform-aws-boilerplate/scripts/lib/toolrun/tooltest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	planSecret  = "PLAN-SECRET"
	applySecret = "APPLY-SECRET"
	// summaryOne は、偽の show の既定（create 1件）に合う terraform の change_summary の行。
	summaryOne = `{"@level":"info","type":"change_summary","changes":{"add":1,"change":0,"import":0,"remove":0,"operation":"plan"}}` + "\n"
	// planLog は、plan の stream の、値を含む info の行。
	planLog   = `{"@level":"info","@message":"` + planSecret + `","type":"log"}` + "\n"
	onePolicy = "package plan.p\n\ndeny contains msg if {\n\tfalse\n\tmsg := \"x\"\n}\n"
)

// fakeFlow は、CI の段の偽の道具を作る。起動ごとに「段 作業ディレクトリの名前 profile と TF_CLI_ARGS_*」を
// calls.log へ書く。段ごとに <段>.out・<段>.stderr・<段>.rc を置けばその振る舞いになる。plan は TF_CLI_ARGS_plan の
// 置き場に plan のファイルを書き、put-object は input.json と body.txt を控える。apply.sleep を置けば、apply は
// SIGINT を受けるまで待つ。偽の道具は /bin/sh に読ませて起動する（書いたばかりのファイルの exec は ETXTBSY で揺れる）。
func fakeFlow(t *testing.T, knobs map[string]string) (toolFunc, string) {
	t.Helper()
	k := t.TempDir()
	defaults := map[string]string{
		stepCallerIdentity + ".out":       callerIdentity,
		stepListAliases + ".out":          withAlias,
		stepBucketEncrypt + ".out":        encKMS(stateKeyARN),
		stepCIPlanNoLock + ".out":         planLog + summaryOne,
		stepCIPlanNoLock + ".rc":          "2",
		stepCIPlanLock + ".out":           planLog + summaryOne,
		stepCIPlanLock + ".rc":            "2",
		stepCIShow + ".out":               planWith(change("a.b", `"create"`), ""),
		stepCIConftest + ".out":           `[{"namespace":"plan.p","successes":1}]`,
		stepCIApply + ".out":              `{"@level":"info","@message":"` + applySecret + `","type":"log"}` + "\n",
		stepCIPutObject + ".out":          `{"VersionId":"v1","ETag":"e"}`,
		stepCIInit + ".out":               "init\n",
		stepCIPermissions + ".out":        "# 結果: 209 件のうち NG 0 件\n",
		"sts-caller-identity.placeholder": "",
	}
	for name, body := range knobs {
		defaults[name] = body
	}
	for name, body := range defaults {
		if body == "\x00" {
			continue
		}
		require.NoError(t, os.WriteFile(filepath.Join(k, name), []byte(body), 0o600))
	}
	script := filepath.Join(k, "tool")
	// 打ち切りの割り込みは、apply の段が何かを起動するより先に受けられるよう、先頭で trap を張る。
	body := `#!/bin/sh
step="$1"; k='` + k + `'
if [ "$step" = ci-terraform-apply ] && [ -e "$k/apply.sleep" ]; then trap 'echo interrupted; exit 1' INT; fi
echo "$step $(basename "$PWD") profile=${AWS_PROFILE:-} region=${AWS_REGION:-} init=${TF_CLI_ARGS_init:-} plan=${TF_CLI_ARGS_plan:-} show=${TF_CLI_ARGS_show:-} apply=${TF_CLI_ARGS_apply:-} rm=${TF_CLI_ARGS_state_rm:-} import=${TF_CLI_ARGS_import:-}" >> "$k/calls.log"
case "$step" in
s3api-put-object) cat input.json >> "$k/upload.log"; echo >> "$k/upload.log"; cp body.txt "$k/body.txt" ;;
s3api-get-bucket-encryption) cat input.json >> "$k/encryption.log" ;;
ci-terraform-plan*) out="${TF_CLI_ARGS_plan#-out=}"; echo tfplan > "$out" ;;
ci-conftest) ls -R > "$k/conftest.ls" ;;
bootstrap-check-plan-permissions) shift; echo "$*" > "$k/permissions.args"; cp plan.json "$k/permissions.plan"; cp decl.json "$k/permissions.decl"; pwd > "$k/permissions.pwd"; env > "$k/permissions.env"; if [ -e "$k/permissions.detail" ]; then cp "$k/permissions.detail" detail.txt; fi ;;
ci-terraform-apply) if [ -e "$k/apply.sleep" ]; then while :; do sleep 0.05; done; fi ;;
s3api-get-object) shift; printf '%s\n' "$@" >> "$k/get.args"; if [ -e "$k/lock.body" ]; then cp "$k/lock.body" lock.json; fi ;;
s3api-delete-object) cat input.json >> "$k/delete.log"; echo >> "$k/delete.log" ;;
git-*) cat > "$k/$step.stdin" ;;
esac
n=$(( $(cat "$k/$step.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$k/$step.n"
if [ -e "$k/$step.$n.out" ]; then cat "$k/$step.$n.out"; elif [ -e "$k/$step.out" ]; then cat "$k/$step.out"; fi
if [ -e "$k/$step.stderr" ]; then cat "$k/$step.stderr" >&2; fi
if [ "$step" = ci-terraform-plan-hold ] && [ -e "$k/hold.sleep" ]; then while :; do sleep 0.05; done; fi
if [ -e "$k/$step.signal" ]; then kill -KILL $$; fi
rc=0; if [ -e "$k/$step.rc" ]; then rc=$(cat "$k/$step.rc"); fi
exit "$rc"
`
	require.NoError(t, os.WriteFile(script, []byte(body), 0o600))
	tool := func(ctx context.Context, d string, env []string, step string, ops ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, "/bin/sh", append([]string{script, step}, ops...)...)
		c.Dir, c.Env = d, env
		return c
	}
	return tool, k
}

func readKnob(t *testing.T, k, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(k, name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	require.NoError(t, err)
	return string(raw)
}

// flow は、make の入口と同じ順で段を起動する。prepare と init が落ちればそこで止まり、それより後の段は
// 落ちても続ける（make の `-`）。
type flow struct {
	t *testing.T
	// skipClose は、make の入口が ci-bootstrap-close を起動し忘れた形を作る。
	skipClose bool
	d         deps
	k         string
	base      string
	state     string
	header    string
	policy    string
	output    string
	summary   string
	stdout    bytes.Buffer
	errs      map[string]error
}

func newFlow(t *testing.T, knobs map[string]string, extra ...string) *flow {
	t.Helper()
	tool, k := fakeFlow(t, knobs)
	base := localBase(t)
	require.NoError(t, os.WriteFile(filepath.Join(base, "env", "admin", "backend.tf"), []byte(backendOK), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(base, "env", "admin", "providers.tf"), []byte(providersOK), 0o600))
	work := t.TempDir()
	f := &flow{t: t, k: k, base: base, state: filepath.Join(work, "ci-plan", "admin-identity.json"),
		header: filepath.Join(work, "header"), policy: policyDirWith(t, map[string]string{"p.rego": onePolicy}),
		output: filepath.Join(work, "output"), summary: filepath.Join(work, "summary"), errs: map[string]error{}}
	require.NoError(t, os.WriteFile(f.header, []byte("commit: "+commitSHA+"\n"), 0o600))
	environ := []string{"PATH=" + os.Getenv("PATH"), "GITHUB_RUN_ID=8", "GITHUB_RUN_ATTEMPT=1", "CI_PR=12",
		"GITHUB_OUTPUT=" + f.output, "GITHUB_STEP_SUMMARY=" + f.summary, "AWS_ACCESS_KEY_ID=outer", "TF_CLI_ARGS_plan=-target=x"}
	for _, kv := range extra {
		name, _, _ := strings.Cut(kv, "=")
		environ = slicesDeletePrefix(environ, name+"=")
		environ = append(environ, kv)
	}
	var stderr bytes.Buffer
	f.d = deps{readFile: os.ReadFile, environ: environ, git: stubGit("", ""), now: time.Now, tool: tool, stderr: &stderr, root: closeRepo(t, "")}
	return f
}

var closeDecl = bootstrapclose.Decl{ManagementEnv: "admin", Usecases: []string{"deployment-identity", "state-backend"}}

// closeRepo は、立ち上げを閉じる順序の段が読む木（root の宣言、検査と分岐の宣言、ci.mk、管理アカウントと log-archive の
// identity root）を持つリポジトリ直下。admin の main.tf は body。log-archive の plan は gate に数えられる。
func closeRepo(t *testing.T, body string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range map[string]string{
		bootstrapclose.DeclFile:            `{"root_decl": {"management_env": "admin", "usecases": {"state-backend": "bootstrap", "deployment-identity": "bootstrap", "organization-baseline": "control"}}}`,
		checksdecl.File:                    closeChecks,
		branchdecl.File:                    closeBranches,
		cientry.Makefile:                   closeCIMk,
		"env/admin/identity/main.tf":       body,
		"env/log-archive/identity/main.tf": "module \"state_backend\" {}\n",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(text), 0o600))
	}
	return root
}

// memberFlow は、メンバーの env の root（env/<env>/<root>）を base に持ち、その env の state の鍵の alias を引ける flow。
func memberFlow(t *testing.T, env, root string) *flow {
	t.Helper()
	f := newFlow(t, map[string]string{
		stepListAliases + ".out": aliasesJSON(managedAlias, aliasEntry("alias/tabp-"+env+"-tfstate", "arn:aws:kms:ap-northeast-1:123456789012:alias/tabp-"+env+"-tfstate", stateKeyID)),
	})
	dir := filepath.Join(f.base, "env", env)
	if root == "identity" {
		dir = filepath.Join(dir, "identity")
	}
	require.NoError(t, os.MkdirAll(dir, 0o700))
	for name, text := range map[string]string{"backend.tf": backendOK, "providers.tf": providersOK} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
	}
	f.state = filepath.Join(filepath.Dir(f.state), env+"-"+root+".json")
	return f
}

func slicesDeletePrefix(env []string, prefix string) []string {
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

func (f *flow) step(name string, args ...string) error {
	err := run(append([]string{name}, args...), &f.stdout, f.d)
	f.errs[name] = err
	return err
}

func (f *flow) all(mode, root string) error {
	return f.allSteps(mode, root, mode == ciModePlan && root == "identity")
}

func (f *flow) allSteps(mode, root string, permissions bool) error {
	f.state = filepath.Join(filepath.Dir(f.state), "admin-"+root+".json")
	if err := f.step("ci-prepare", "-mode", mode, "-project", "tabp", "-env", "admin", "-root", root,
		"-profile", "tabp-admin-ci-"+mode, "-base", f.base, "-header", f.header, "-state", f.state); err != nil {
		return err
	}
	if err := f.step("ci-init", "-state", f.state); err != nil {
		return err
	}
	_ = f.step("ci-plan", "-state", f.state)
	_ = f.step("ci-policy", "-state", f.state, "-work", "tmp/ci-policy", "-policy", f.policy, "-decl", fileWith(f.t, "{}"), "-layer", fileWith(f.t, "{}"), "-namespace", "plan.p")
	if permissions {
		_ = f.step("ci-permissions", "-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(f.t, `{}`))
	}
	if closeRequired(mode, root, "admin") && !f.skipClose {
		_ = f.step("ci-bootstrap-close", "-state", f.state)
	}
	if mode == ciModeApply {
		_ = f.step("ci-apply", "-state", f.state, "-timeout", "5s")
	}
	_ = f.step("ci-upload", "-state", f.state)

	return f.step("ci-finish", "-state", f.state)
}

func (f *flow) calls() string { return readKnob(f.t, f.k, "calls.log") }

func (f *flow) public() {
	f.t.Helper()
	summary := readKnob(f.t, filepath.Dir(f.summary), "summary")
	for _, line := range strings.Split(f.stdout.String()+"\n"+html.UnescapeString(summary), "\n") {
		if strings.HasPrefix(line, publicdiag.Prefix) {
			assert.True(f.t, publicdiag.Valid(line), line)
		}
	}
	for _, v := range []string{planSecret, applySecret, account} {
		assert.NotContains(f.t, f.stdout.String(), v)
		assert.NotContains(f.t, summary, v)
		for _, err := range f.errs {
			if err != nil {
				assert.NotContains(f.t, err.Error(), v)
			}
		}
	}
}

func (f *flow) leftovers() {
	f.t.Helper()
	out, jsonPath, tfplan := ciStatePaths(f.state)
	for _, p := range []string{out, jsonPath, tfplan} {
		assert.NoFileExists(f.t, p, "アカウント ID を含むファイルが残っています")
	}
}

func Test_ciFinishStep(t *testing.T) {
	t.Parallel()

	t.Run("plan の入口は lock を取らずに plan し、Policy を掛け、apply せず、全文を plan の出力の Bucket に置く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModePlan, "identity"))
		calls := f.calls()
		assert.Contains(t, calls, stepCIPlanNoLock+" identity profile=tabp-admin-ci-plan region= init= plan=-out=")
		assert.NotContains(t, calls, stepCIPlanLock+" ")
		assert.NotContains(t, calls, stepCIApply)
		assert.Contains(t, calls, stepCIInit+" identity profile=tabp-admin-ci-plan region= init=-backend-config=bucket=tabp-admin-tfstate-"+account+"-ap-northeast-1-an -backend-config=kms_key_id="+stateKeyARN+" plan= ")
		assert.JSONEq(t, `{"Bucket":"tabp-admin-tfplan-`+account+`-ap-northeast-1-an","Key":"pr/12/8-1-admin-identity.txt","ChecksumSHA256":"`+mustSHA(t, readKnob(t, f.k, "body.txt"))+`","ExpectedBucketOwner":"`+account+`"}`, strings.TrimSpace(readKnob(t, f.k, "upload.log")))
		body := readKnob(t, f.k, "body.txt")
		assert.True(t, strings.HasPrefix(body, "commit: "+commitSHA+"\n"), body)
		assert.Contains(t, body, "init\n"+planLog)
		assert.NotContains(t, f.stdout.String(), publicdiag.Prefix, "成功した plan（終了コード 2）は診断の行を出さない")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "### admin-identity\n\nPlan: 0 to import, 1 to add, 0 to change, 0 to destroy.\n")
		assert.Empty(t, readKnob(t, filepath.Dir(f.output), "output"))
		assert.Contains(t, f.stdout.String(), "plan の終了コード: 2\n")
		assert.Contains(t, f.stdout.String(), "✅ plan.p: 規則 1 件を評価し、違反はありません")
		f.public()
		f.leftovers()
	})

	t.Run("apply の入口は lock を取って plan し直し、Policy を通った plan を apply し、outputs に要約を書く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModeApply, "identity"))
		calls := f.calls()
		assert.Contains(t, calls, stepCIPlanLock+" identity profile=tabp-admin-ci-apply")
		assert.NotContains(t, calls, stepCIPlanNoLock)
		assert.Contains(t, calls, stepCIApply+" identity profile=tabp-admin-ci-apply region= init= plan= show= apply=-input=false -no-color -json /")
		assert.Less(t, strings.Index(calls, stepCIConftest), strings.Index(calls, stepCIApply))
		assert.Contains(t, readKnob(t, f.k, "upload.log"), `"Bucket":"tabp-admin-tfplan-`)
		assert.Contains(t, readKnob(t, f.k, "upload.log"), `"Key":"apply/8-1-admin-identity.txt"`)
		assert.Contains(t, readKnob(t, f.k, "body.txt"), applySecret)
		assert.Equal(t, "plan=Plan: 0 to import, 1 to add, 0 to change, 0 to destroy.\n", readKnob(t, filepath.Dir(f.output), "output"))
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "apply が終わりました")
		f.public()
		f.leftovers()
	})

	t.Run("workload root の apply の全文は apply の出力の Bucket に置く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModeApply, "workload"))
		assert.Contains(t, f.calls(), stepCIApply+" admin profile=")
		assert.Contains(t, readKnob(t, f.k, "upload.log"), `"Bucket":"tabp-admin-tfapply-`)
		assert.Contains(t, readKnob(t, f.k, "upload.log"), `"Key":"apply/8-1-admin-workload.txt"`)
	})

	for name, c := range map[string]struct {
		knobs   map[string]string
		failure string
		apply   bool
		upload  bool
		code    int
	}{
		"plan が落ちれば Policy も apply もせず、全文を置いて plan で落ち、判定として終了コード 1": {
			knobs: map[string]string{stepCIPlanLock + ".rc": "1"}, failure: "plan", upload: true, code: 1},
		"plan が lock を取れなければ lock で落ち、判定として終了コード 1": {
			knobs: map[string]string{stepCIPlanLock + ".rc": "1", stepCIPlanLock + ".out": "Error: " + lockError + "\n"}, failure: "lock", upload: true, code: 1},
		"plan の JSON の変更と終了コードが食い違えば plan で落ち、判定に届かず終了コード 2": {
			knobs: map[string]string{stepCIPlanLock + ".rc": "0"}, failure: "plan", upload: true, code: 2},
		"Policy を通らなければ apply せず、全文を置いて policy で落ち、判定として終了コード 1": {
			knobs: map[string]string{stepCIConftest + ".out": `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"bad"}]}]`}, failure: "policy", upload: true, code: 1},
		"Policy の規則が1つも評価されなければ policy で落ち、判定に届かず終了コード 2": {
			knobs: map[string]string{stepCIConftest + ".out": `[]`}, failure: "policy", upload: true, code: 2},
		"apply が落ちれば全文を置いて apply で落ち、判定として終了コード 1": {
			knobs: map[string]string{stepCIApply + ".rc": "1"}, failure: "apply", apply: true, upload: true, code: 1},
		"apply が lock を取れなければ lock で落ち、判定として終了コード 1": {
			knobs: map[string]string{stepCIApply + ".rc": "1", stepCIApply + ".out": lockError + "\n"}, failure: "lock", apply: true, upload: true, code: 1},
		"apply が終わった後に全文を置けなければ upload で落ち、判定に届かず終了コード 2": {
			knobs: map[string]string{stepCIPutObject + ".rc": "1"}, failure: "upload", apply: true, upload: true, code: 2},
		"版 ID の無い応答は置けなかったとして落ち、終了コード 2": {
			knobs: map[string]string{stepCIPutObject + ".out": `{}`}, failure: "upload", apply: true, upload: true, code: 2},
		"plan が判定で落ちた後に全文を置けなくても、plan の判定は上書きされず終了コード 1": {
			knobs: map[string]string{stepCIPlanLock + ".rc": "1", stepCIPutObject + ".rc": "1"}, failure: "plan", upload: true, code: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, c.knobs)
			err := f.all(ciModeApply, "identity")
			require.Error(t, err)
			assert.Equal(t, c.code, exitCode(err), err.Error())
			if c.code == 2 {
				require.ErrorIs(t, err, errCINotEstablished)
			}
			assert.Equal(t, "failure="+c.failure+"\n", readKnob(t, filepath.Dir(f.output), "output"))
			assert.Equal(t, c.apply, strings.Contains(f.calls(), stepCIApply), f.calls())
			assert.Equal(t, c.upload, readKnob(t, f.k, "upload.log") != "")
			assert.NotContains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "apply が終わりました")
			f.public()
			f.leftovers()
		})
	}

	for name, step := range map[string]string{
		"plan を起動できなければ、plan で落ち、判定に届かず終了コード 2":   stepCIPlanLock,
		"apply を起動できなければ、apply で落ち、判定に届かず終了コード 2": stepCIApply,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, nil)
			inner := f.d.tool
			f.d.tool = func(ctx context.Context, dir string, env []string, s string, ops ...string) *exec.Cmd {
				if s == step {
					return tooltest.Missing(ctx, dir, env, s, ops...)
				}
				return inner(ctx, dir, env, s, ops...)
			}
			err := f.all(ciModeApply, "identity")
			require.ErrorIs(t, err, errCINotEstablished)
			assert.NotErrorIs(t, err, errCIFailed)
			assert.Equal(t, 2, exitCode(err))
		})
	}

	t.Run("管理アカウントの identity root の plan の入口は、Policy の後に権限を評価し、全文を置いて終わる", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModePlan, "identity"))
		calls := f.calls()
		assert.Contains(t, calls, stepCIPermissions+" permissions-")
		assert.Less(t, strings.Index(calls, stepCIConftest), strings.Index(calls, stepCIPermissions))
		assert.Less(t, strings.Index(calls, stepCIPermissions), strings.Index(calls, stepCIPutObject))
		assert.Contains(t, f.stdout.String(), "# 結果: 209 件のうち NG 0 件\n")
		assert.Contains(t, f.stdout.String(), "✅ CI の role の権限が表と一致しました")
		assert.Contains(t, f.stdout.String(), "✅ admin を手放す removed block はありません（admin の identity root の .tf 1 件、removed block 0 件を読みました）\n")
		f.public()
		f.leftovers()
	})

	t.Run("identity root の plan の入口で ci-bootstrap-close が走らなければ、finish が bootstrap-close の段で落とす", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		f.skipClose = true
		err := f.all(ciModePlan, "identity")
		require.ErrorIs(t, err, errCINotEstablished)
		assert.Contains(t, err.Error(), "失敗の段: "+stageClose)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("管理アカウントの identity root の apply の入口で ci-bootstrap-close が走らなければ、apply せず、finish が bootstrap-close の段で落とす", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		f.skipClose = true
		err := f.all(ciModeApply, "identity")
		require.ErrorIs(t, err, errCINotEstablished)
		assert.Contains(t, err.Error(), "失敗の段: "+stageClose)
		assert.Equal(t, 2, exitCode(err))
		assert.NotContains(t, readKnob(t, f.k, "calls.log"), stepCIApply)
	})

	t.Run("管理アカウントの identity root の apply の入口は、メンバーの構成物の削除を含む plan を当てず、bootstrap-close で落ち判定として終了コード 1", func(t *testing.T) {
		t.Parallel()
		summaryDelete := `{"@level":"info","type":"change_summary","changes":{"add":0,"change":0,"import":0,"remove":1,"operation":"plan"}}` + "\n"
		f := newFlow(t, map[string]string{stepCIPlanLock + ".out": planLog + summaryDelete, stepCIPlanNoLock + ".out": planLog + summaryDelete, stepCIShow + ".out": `{"format_version":"1.2",` +
			`"prior_state":{"values":{"root_module":{"child_modules":[{"resources":[{"address":"module.state_backend_dev.aws_s3_bucket.this","mode":"managed"}]}]}}},` +
			`"resource_changes":[{"address":"module.state_backend_dev.aws_s3_bucket.this","mode":"managed","change":{"actions":["delete"]}}],"output_changes":{}}`})
		err := f.all(ciModeApply, "identity")
		require.ErrorIs(t, err, errCIFailed)
		assert.Contains(t, err.Error(), "失敗の段: "+stageClose)
		assert.Equal(t, 1, exitCode(err))
		assert.NotContains(t, readKnob(t, f.k, "calls.log"), stepCIApply)
		assert.Contains(t, f.stdout.String(), "メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 0 件\n")
	})

	t.Run("立ち上げを閉じる順序が守られていなければ、全文を置いて bootstrap-close で落ち、判定として終了コード 1", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		f.d.root = closeRepo(t, closeRemoved)
		require.NoError(t, os.WriteFile(filepath.Join(f.d.root, checksdecl.File), []byte(closeOtherChecks), 0o600))
		err := f.all(ciModePlan, "identity")
		require.ErrorIs(t, err, errCIFailed)
		assert.Contains(t, err.Error(), "失敗の段: "+stageClose)
		assert.Equal(t, 1, exitCode(err))
	})

	t.Run("権限の段が要る入口で ci-permissions が走らなければ、finish が permissions の段で落とす", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		err := f.allSteps(ciModePlan, "identity", false)
		require.ErrorIs(t, err, errCINotEstablished)
		assert.Contains(t, err.Error(), "失敗の段: "+stagePermissions)
		assert.Equal(t, 2, exitCode(err))
		assert.NotEmpty(t, readKnob(t, f.k, "upload.log"), "upload は権限の段の成否に関わらず走る")
	})

	for name, c := range map[string]struct {
		knobs map[string]string
		want  error
		code  int
	}{
		"権限が表と一致しなければ、全文を置いて permissions で落ち、判定として終了コード 1": {map[string]string{stepCIPermissions + ".rc": "1"}, errCIFailed, 1},
		"権限を評価できなければ、全文を置いて permissions で落ち、判定に届かず終了コード 2": {map[string]string{stepCIPermissions + ".rc": "2"}, errCINotEstablished, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, c.knobs)
			err := f.all(ciModePlan, "identity")
			require.ErrorIs(t, err, c.want)
			assert.Contains(t, err.Error(), "失敗の段: "+stagePermissions)
			assert.Equal(t, c.code, exitCode(err))
			assert.NotEmpty(t, readKnob(t, f.k, "upload.log"))
			f.leftovers()
		})
	}

	for name, c := range map[string]struct {
		knobs map[string]string
		stage string
	}{
		"Policy の違反": {map[string]string{stepCIConftest + ".out": `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"bad"}]}]`}, stagePolicy},
		"plan の失敗":   {map[string]string{stepCIPlanNoLock + ".rc": "1"}, stagePlan},
	} {
		t.Run("権限の段が要る入口で"+name+"なら、bootstrap-check を起動せず、失敗の段は "+c.stage+" のまま終了コード 1", func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, c.knobs)
			err := f.all(ciModePlan, "identity")
			require.ErrorIs(t, err, errCIFailed)
			assert.Contains(t, err.Error(), "失敗の段: "+c.stage)
			assert.Equal(t, 1, exitCode(err))
			assert.NotContains(t, f.calls(), stepCIPermissions)
		})
	}

	t.Run("plan の入口の失敗は outputs に書かずに落ちる", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIPlanNoLock + ".rc": "1"})
		require.ErrorIs(t, f.all(ciModePlan, "identity"), errCIFailed)
		assert.Empty(t, readKnob(t, filepath.Dir(f.output), "output"))
		assert.NotEmpty(t, readKnob(t, f.k, "upload.log"))
	})

	t.Run("apply が終わった後に job summary へ書けなければ applied で落ちる", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, os.MkdirAll(f.summary, 0o700))
		require.ErrorIs(t, f.all(ciModeApply, "identity"), errCIOutput)
		assert.Contains(t, readKnob(t, filepath.Dir(f.output), "output"), "failure=applied\n")
	})

	t.Run("段が state に終わりを書かずに落ちていれば、判定に届いていないので errCINotEstablished で終了コード 2（失敗の種類は従来どおり書く）", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		err := f.step("ci-finish", "-state", f.state)
		require.ErrorIs(t, err, errCINotEstablished)
		assert.NotErrorIs(t, err, errCIUnfinish, "判定の sentinel を包むと終了コードが 1 になる")
		assert.Equal(t, 2, exitCode(err))
		assert.Equal(t, "failure=plan\n", readKnob(t, filepath.Dir(f.output), "output"))
		f.leftovers()
	})

	preparedState := func(t *testing.T, established bool, drop bool) *flow {
		t.Helper()
		f := newFlow(t, nil)
		require.NoError(t, f.step("ci-prepare", "-mode", ciModePlan, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		st, err := loadCIState(f.state)
		require.NoError(t, err)
		st.Stage, st.Established = stagePlan, established
		require.NoError(t, st.save(f.state))
		if drop {
			raw, err := os.ReadFile(f.state) //nolint:gosec // t.TempDir() 由来
			require.NoError(t, err)
			var m map[string]any
			require.NoError(t, json.Unmarshal(raw, &m))
			delete(m, "established")
			raw, err = json.Marshal(m)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(f.state, raw, 0o600))
		}
		return f
	}

	t.Run("判定として落ちた段（established）は従来どおり errCIUnfinish で終了コード 1", func(t *testing.T) {
		t.Parallel()
		f := preparedState(t, true, false)
		err := f.step("ci-finish", "-state", f.state)
		require.ErrorIs(t, err, errCIUnfinish)
		assert.Equal(t, 1, exitCode(err))
	})

	t.Run("upload まで終わった失敗でも、判定に届いていなければ errCIFailed を包まず errCINotEstablished で終了コード 2", func(t *testing.T) {
		t.Parallel()
		f := preparedState(t, false, false)
		st, err := loadCIState(f.state)
		require.NoError(t, err)
		st.Done = append(st.Done, stagePlan, stagePolicy, stageUpload)
		require.NoError(t, st.save(f.state))
		err = f.step("ci-finish", "-state", f.state)
		require.ErrorIs(t, err, errCINotEstablished)
		assert.NotErrorIs(t, err, errCIFailed)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("upload まで終わった判定の失敗は errCIFailed で終了コード 1", func(t *testing.T) {
		t.Parallel()
		f := preparedState(t, true, false)
		st, err := loadCIState(f.state)
		require.NoError(t, err)
		st.Done = append(st.Done, stagePlan, stagePolicy, stageUpload)
		require.NoError(t, st.save(f.state))
		err = f.step("ci-finish", "-state", f.state)
		require.ErrorIs(t, err, errCIFailed)
		assert.Equal(t, 1, exitCode(err))
	})

	for name, c := range map[string]struct {
		established bool
		want        error
		code        int
	}{
		"判定に届かない失敗は、失敗の種類を書けなくても終了コード 2 のまま":       {false, errCINotEstablished, 2},
		"判定の失敗は、失敗の種類を書けなくても errCIFailed で終了コード 1": {true, errCIFailed, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, nil)
			require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
				"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
			require.NoError(t, f.step("ci-init", "-state", f.state))
			st, err := loadCIState(f.state)
			require.NoError(t, err)
			st.Stage, st.Established = stagePlan, c.established
			st.Done = append(st.Done, stagePlan, stagePolicy, stageApply, stageUpload)
			require.NoError(t, st.save(f.state))
			require.NoError(t, os.MkdirAll(f.output, 0o700), "GITHUB_OUTPUT をディレクトリにして書き込みを落とす")
			err = f.step("ci-finish", "-state", f.state)
			require.ErrorIs(t, err, c.want)
			require.ErrorIs(t, err, errCIOutput)
			assert.Equal(t, c.code, exitCode(err))
		})
	}

	t.Run("established を持たない古い state の失敗は、成り立たない側（2）に倒す", func(t *testing.T) {
		t.Parallel()
		f := preparedState(t, true, true)
		err := f.step("ci-finish", "-state", f.state)
		require.ErrorIs(t, err, errCINotEstablished)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("state が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := ciFinishStep([]string{"-state", filepath.Join(t.TempDir(), "none.json")}, testDeps(nil))
		require.ErrorIs(t, err, errCIState)
	})
}

func mustSHA(t *testing.T, body string) string {
	t.Helper()
	p := fileWith(t, body)
	sha, err := fileSHA256(p, os.ReadFile)
	require.NoError(t, err)
	return sha
}

func Test_ciPrepareStep(t *testing.T) {
	t.Parallel()

	prepare := func(f *flow, extra ...string) error {
		return f.step("ci-prepare", append([]string{"-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state}, extra...)...)
	}

	t.Run("全文の1行目を書いて端末に出し、state を所有者だけが読める権限で書く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, prepare(f))
		assert.True(t, strings.HasPrefix(f.stdout.String(), "commit: "+commitSHA+"\n"))
		info, err := os.Stat(f.state)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		s, err := loadCIState(f.state)
		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(s.TFPlan), "terraform は root で起動するので絶対パスで渡す")
		assert.JSONEq(t, `{"Bucket":"tabp-admin-tfstate-`+account+`-ap-northeast-1-an","ExpectedBucketOwner":"`+account+`"}`, readKnob(t, f.k, "encryption.log"))
		assert.NotContains(t, f.calls(), "profile=outer")
	})

	for name, c := range map[string]struct {
		knobs map[string]string
		extra []string
		calls bool
	}{
		"呼び出し元を取れなければ":      {knobs: map[string]string{stepCallerIdentity + ".rc": "1"}, calls: true},
		"state の鍵を決められなければ": {knobs: map[string]string{stepListAliases + ".out": withoutAlias}, calls: true},
		"run の番号が無ければ":      {extra: []string{"GITHUB_RUN_ID="}},
	} {
		t.Run(name+"、state を書かずに failure に prepare を書く", func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, c.knobs, c.extra...)
			require.Error(t, prepare(f))
			assert.NoFileExists(t, f.state)
			assert.Equal(t, "failure=prepare\n", readKnob(t, filepath.Dir(f.output), "output"))
			assert.Equal(t, c.calls, f.calls() != "")
			f.leftovers()
		})
	}

	t.Run("1行目が空なら aws を起動しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, os.WriteFile(f.header, nil, 0o600))
		require.ErrorIs(t, prepare(f), errCIHeader)
		assert.Empty(t, f.calls())
	})

	t.Run("plan の入口は失敗しても outputs に書かない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCallerIdentity + ".rc": "1"})
		require.Error(t, prepare(f, "-mode", ciModePlan))
		assert.Empty(t, readKnob(t, filepath.Dir(f.output), "output"))
	})

	t.Run("引数の誤りは errUsage", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.ErrorIs(t, prepare(f, "-mode", "x"), errUsage)
		require.ErrorIs(t, f.step("ci-prepare", "-x"), errUsage)
	})

	for name, c := range map[string]struct {
		extra []string
		want  bool
		close bool
	}{
		"管理アカウントの identity root の plan の入口": {[]string{"-mode", ciModePlan}, true, true},
		"identity root の apply の入口":         {[]string{"-mode", ciModeApply}, false, true},
		"identity root の lock を残す入口":        {[]string{"-mode", ciModeHold}, false, false},
		"workload root の plan の入口":          {[]string{"-mode", ciModePlan, "-root", "workload"}, false, false},
	} {
		t.Run(name+"の権限の段と立ち上げを閉じる順序の段が要るかを、入口の値から state に残す", func(t *testing.T) {
			t.Parallel()
			f := newFlow(t, nil)
			require.NoError(t, prepare(f, c.extra...))
			s, err := loadCIState(f.state)
			require.NoError(t, err)
			assert.Equal(t, c.want, s.Permissions)
			assert.Equal(t, c.close, s.Close)
			assert.Equal(t, "tabp", s.Project)
		})
	}

	// 手元の apply の入口。 v1.0.0 で削除: #141
	t.Run("手元の入口は、呼び出し元が break-glass の role でなければ state を書かずに errLocalCaller で落ち、init しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCallerIdentity + ".out": account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-admin-ci-apply-identity/gha\n"})
		err := prepare(f, "-mode", ciModeLocal)
		require.ErrorIs(t, err, errLocalCaller)
		assert.NoFileExists(t, f.state)
		assert.NotContains(t, f.calls(), stepCIInit)
		assert.NotContains(t, f.calls(), stepListAliases)
		assert.Empty(t, readKnob(t, filepath.Dir(f.output), "output"))
	})

	t.Run("手元の入口は、break-glass の role なら出力の Bucket と key を求めずに state を書く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCallerIdentity + ".out": account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-break-glass/owner\n"}, "GITHUB_RUN_ID=")
		require.NoError(t, prepare(f, "-mode", ciModeLocal))
		s, err := loadCIState(f.state)
		require.NoError(t, err)
		assert.Equal(t, ciModeLocal, s.Mode)
		assert.Equal(t, account, s.Account)
		assert.Empty(t, s.OutBucket)
		assert.Empty(t, s.Key)
		assert.False(t, s.Permissions)
	})

	// v1.0.0 で削除: #141
	t.Run("手元の入口は、呼び出し元のアカウントで env の state Bucket を読めなければ state を書かずに errLocalAccount で落ち、init しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{
			stepCallerIdentity + ".out": account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-break-glass/owner\n",
			stepBucketEncrypt + ".rc":   "254",
		}, "GITHUB_RUN_ID=")
		err := prepare(f, "-mode", ciModeLocal)
		require.ErrorIs(t, err, errLocalAccount)
		require.ErrorIs(t, err, errLocalAWS, "元の aws の失敗を連鎖に残す")
		assert.Equal(t, 2, exitCode(err), "aws の一時の失敗と区別できないので判定（1）にしない")
		assert.NoFileExists(t, f.state)
		assert.NotContains(t, f.calls(), stepCIInit)
	})

	// v1.0.0 で削除: #141
	t.Run("CI の入口は、state Bucket を読めない失敗を errLocalAccount にしない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepBucketEncrypt + ".rc": "254"})
		err := prepare(f)
		require.Error(t, err)
		require.NotErrorIs(t, err, errLocalAccount)
	})

	// v1.0.0 で削除: #141
	t.Run("手元の入口は、メンバーの env でも、そのアカウントの env の state Bucket を引く", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{
			stepCallerIdentity + ".out": account + "\tarn:aws:sts::" + account + ":assumed-role/tabp-break-glass/owner\n",
			stepListAliases + ".out":    aliasesJSON(managedAlias, aliasEntry("alias/tabp-security-tfstate", "arn:aws:kms:ap-northeast-1:123456789012:alias/tabp-security-tfstate", stateKeyID)),
		}, "GITHUB_RUN_ID=")
		require.NoError(t, os.MkdirAll(filepath.Join(f.base, "env", "security", "identity"), 0o700))
		for name, text := range map[string]string{"backend.tf": backendOK, "providers.tf": providersOK} {
			require.NoError(t, os.WriteFile(filepath.Join(f.base, "env", "security", "identity", name), []byte(text), 0o600))
		}
		require.NoError(t, prepare(f, "-mode", ciModeLocal, "-env", "security"))
		assert.JSONEq(t, `{"Bucket":"tabp-security-tfstate-`+account+`-ap-northeast-1-an","ExpectedBucketOwner":"`+account+`"}`, readKnob(t, f.k, "encryption.log"))
		_, err := loadCIState(f.state)
		require.NoError(t, err)
	})

	t.Run("-permissions のフラグは受けない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.ErrorIs(t, prepare(f, "-mode", ciModePlan, "-permissions"), errUsage)
		assert.Empty(t, f.calls())
	})

	stale := func(t *testing.T, f *flow) string {
		t.Helper()
		bin := filepath.Join(f.d.root, filepath.FromSlash(bootstrapCheckBin))
		require.NoError(t, os.MkdirAll(filepath.Dir(bin), 0o700))
		require.NoError(t, os.WriteFile(bin, []byte("old"), 0o600))
		return bin
	}

	t.Run("権限の段が要る入口は、前の build の bootstrap-check を消す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		bin := stale(t, f)
		require.NoError(t, prepare(f, "-mode", ciModePlan))
		assert.NoFileExists(t, bin)
	})

	t.Run("権限の段が要らない入口は、bootstrap-check を消さない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		bin := stale(t, f)
		require.NoError(t, prepare(f, "-mode", ciModeApply))
		assert.FileExists(t, bin)
	})

	t.Run("前の bootstrap-check を消せなければ、aws を起動せずに prepare が失敗する", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		bin := filepath.Join(f.d.root, filepath.FromSlash(bootstrapCheckBin))
		require.NoError(t, os.MkdirAll(filepath.Join(bin, "x"), 0o700), "中身のあるディレクトリにして消せなくする")
		require.ErrorIs(t, prepare(f, "-mode", ciModePlan), errCIState)
		assert.NoFileExists(t, f.state)
		assert.Empty(t, f.calls())
	})
}

func Test_ciPrepareState(t *testing.T) {
	t.Parallel()

	t.Run("形の違う root は失敗する", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		_, err := ciPrepareState(f.d, &bytes.Buffer{}, ciModePlan, "tabp", "admin", "x", "p", f.base, f.header, f.state)
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("メンバーの identity root の apply は、立ち上げを閉じる順序の段を要る", func(t *testing.T) {
		t.Parallel()
		f := memberFlow(t, "sandbox", "identity")
		s, err := ciPrepareState(f.d, &bytes.Buffer{}, ciModeApply, "tabp", "sandbox", "identity", "p", f.base, f.header, f.state)
		require.NoError(t, err)
		assert.True(t, s.Close)
	})

	t.Run("管理アカウントの identity root の apply も、立ち上げを閉じる段を要る", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		s, err := ciPrepareState(f.d, &bytes.Buffer{}, ciModeApply, "tabp", "admin", "identity", "p", f.base, f.header, f.state)
		require.NoError(t, err)
		assert.True(t, s.Close)
	})

	t.Run("workload root の apply は root の宣言を読まない", func(t *testing.T) {
		t.Parallel()
		f := memberFlow(t, "sandbox", "workload")
		require.NoError(t, os.Remove(filepath.Join(f.d.root, bootstrapclose.DeclFile)))
		s, err := ciPrepareState(f.d, &bytes.Buffer{}, ciModeApply, "tabp", "sandbox", "workload", "p", f.base, f.header, f.state)
		require.NoError(t, err)
		assert.False(t, s.Close)
	})

	t.Run("root の宣言を読めなければ、identity root の apply を準備しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, os.Remove(filepath.Join(f.d.root, bootstrapclose.DeclFile)))
		_, err := ciPrepareState(f.d, &bytes.Buffer{}, ciModeApply, "tabp", "sandbox", "identity", "p", f.base, f.header, f.state)
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})
}

func Test_ciInitStep(t *testing.T) {
	t.Parallel()

	t.Run("init が落ちれば、全文を消して failure に prepare を書き、全文はランナーの外に出さない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIInit + ".rc": "1", stepCIInit + ".out": planSecret})
		require.ErrorIs(t, f.all(ciModeApply, "identity"), errCIInit)
		assert.NotContains(t, f.calls(), stepCIPlanLock)
		assert.Empty(t, readKnob(t, f.k, "upload.log"))
		assert.Equal(t, "failure=prepare\n", readKnob(t, filepath.Dir(f.output), "output"))
		f.public()
		f.leftovers()
	})

	t.Run("state を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := ciInitStep([]string{"-state", fileWith(t, "{}")}, testDeps(nil))
		require.ErrorIs(t, err, errCIState)
	})
}

func Test_ciRunInit(t *testing.T) {
	t.Parallel()

	t.Run("prepare が終わっていなければ terraform を起動しない", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		require.ErrorIs(t, ciRunInit(ciState{Mode: ciModePlan, Dir: t.TempDir(), Out: fileWith(t, "")}, deps{tool: tool}), errCIState)
		assert.Empty(t, readKnob(t, k, "calls.log"))
	})

	prepared := func(t *testing.T) ciState {
		t.Helper()
		return ciState{Mode: ciModePlan, Dir: t.TempDir(), Out: fileWith(t, ""), Done: []string{stagePrepare}, InitArgs: []string{"-backend-config=bucket=b"}}
	}

	t.Run("init が 0 以外なら errCIInit で、終了コード 2", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIInit + ".rc": "1"})
		err := ciRunInit(prepared(t), deps{tool: tool, stderr: &bytes.Buffer{}})
		require.ErrorIs(t, err, errCIInit)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("init を起動できなければ ErrTool で、終了コード 2", func(t *testing.T) {
		t.Parallel()
		err := ciRunInit(prepared(t), deps{tool: tooltest.Missing})
		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.NotErrorIs(t, err, errCIInit)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("init が失敗したら、許可の文法に当たる診断の行を stderr に出す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIInit + ".rc": "1", stepCIInit + ".out": `{"@level":"error","type":"diagnostic","diagnostic":` +
			`{"severity":"error","summary":"Failed to get existing workspaces: operation error S3: ListObjectsV2, https response error StatusCode: 403, ` +
			`RequestID: a, HostID: b, api error AccessDenied: arn:aws:iam::` + account + `:role/x","address":""}}` + "\n"})
		require.NoError(t, f.step("ci-prepare", "-mode", ciModePlan, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.ErrorIs(t, f.step("ci-init", "-state", f.state), errCIInit)
		stderr := f.d.stderr.(*bytes.Buffer).String()
		assert.Contains(t, stderr, "診断: kind=api-error; service=S3; operation=ListObjectsV2; status=403; code=AccessDenied\n")
		assert.NotContains(t, stderr, account)
	})
}

func Test_ciPlanStep(t *testing.T) {
	t.Parallel()

	t.Run("init が終わっていなければ plan しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.step("ci-prepare", "-mode", ciModePlan, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		assert.NotContains(t, f.calls(), "ci-terraform-plan")
	})

	t.Run("引数の誤りは errUsage", func(t *testing.T) {
		t.Parallel()
		_, err := ciPlanStep([]string{"x"}, testDeps(nil), &bytes.Buffer{})
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_ciRunPlan(t *testing.T) {
	t.Parallel()

	t.Run("呼び出し元の TF_CLI_ARGS_plan を渡さず、plan のファイルの置き場だけを渡す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModePlan, "identity"))
		assert.NotContains(t, f.calls(), "-target=x")
	})

	t.Run("変わる resource の一覧をログと job summary に出し、値と識別子を出さない", func(t *testing.T) {
		t.Parallel()
		show := `{"format_version":"1.2","resource_changes":[` +
			`{"address":"a.b[\"` + account + `\"]","change":{"actions":["create"],"after":{"v":"` + planSecret + `"}}},` +
			`{"address":"a.c[\"x<y\"]","change":{"actions":["update"],"before":{"v":"` + planSecret + `"}}}]}`
		f := newFlow(t, map[string]string{
			stepCIShow + ".out":       show,
			stepCIPlanNoLock + ".out": planLog + summaryLine(1, 1),
		})
		require.NoError(t, f.all(ciModePlan, "identity"))
		assert.Contains(t, f.stdout.String(), "変わる resource（2 件）:\n  create a.b[<伏せた key>]\n  update a.c[<伏せた key>]\n")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"),
			"Plan: 0 to import, 1 to add, 1 to change, 0 to destroy.\n\n<pre>\ncreate a.b[&lt;伏せた key&gt;]\nupdate a.c[&lt;伏せた key&gt;]\n</pre>\n\n- key:")
		assert.NotContains(t, readKnob(t, filepath.Dir(f.summary), "summary"), planSecret)
		assert.NotContains(t, readKnob(t, filepath.Dir(f.summary), "summary"), account)
		f.public()
	})

	t.Run("apply の入口も、plan し直した一覧をログに出す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModeApply, "identity"))
		assert.Contains(t, f.stdout.String(), "変わる resource（1 件）:\n  create a.b\n")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "<pre>\ncreate a.b\n</pre>")
		assert.Contains(t, readKnob(t, filepath.Dir(f.output), "output"), "plan=Plan: 0 to import, 1 to add, 0 to change, 0 to destroy.\n")
	})

	t.Run("一覧の件数が change_summary と食い違えば plan の段で落ち、判定に届かないので終了コード 2", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIPlanNoLock + ".out": planLog + summaryLine(2, 0)})
		err := f.all(ciModePlan, "identity")
		require.ErrorIs(t, f.errs["ci-plan"], errPlanList)
		require.ErrorIs(t, err, errCINotEstablished)
		assert.Equal(t, 2, exitCode(err))
		assert.NotContains(t, f.stdout.String(), "変わる resource")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "失敗の段: plan", "失敗の経路でも job summary を書く")
		assert.NotEmpty(t, readKnob(t, f.k, "body.txt"), "落ちても全文は置く")
		f.public()
		f.leftovers()
	})

	t.Run("plan の stream に change_summary が無ければ plan の段で落ちる", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIPlanNoLock + ".out": planLog})
		require.Error(t, f.all(ciModePlan, "identity"))
		require.ErrorIs(t, f.errs["ci-plan"], errChangeSummary)
	})

	t.Run("plan の失敗の診断を、許可の文法に当たる欄だけでログと job summary に出す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIPlanNoLock + ".rc": "1", stepCIPlanNoLock + ".out": planLog + `{"@level":"error","@message":"Error: creating IAM Role","type":"diagnostic","diagnostic":{"severity":"error",` +
			`"summary":"creating IAM Role (x): operation error IAM: CreateRole, https response error StatusCode: 403, RequestID: r, ` +
			`api error AccessDenied: User: arn:aws:sts::` + account + `:assumed-role/tabp-admin-ci-apply-identity/gha is not authorized ` +
			`to perform: iam:CreateRole on resource: x because no identity-based policy allows the iam:CreateRole action",` +
			`"detail":"","address":"aws_iam_role.this[\"` + account + `\"]"}}` + "\n"})
		require.Error(t, f.all(ciModePlan, "identity"))
		want := "診断: kind=iam-deny; address=aws_iam_role.this[<伏せた key>]; service=IAM; operation=CreateRole; status=403; " +
			"code=AccessDenied; action=iam:CreateRole; reason=implicit:identity-based"
		assert.Contains(t, f.stdout.String(), want+"\n")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), "失敗の段: plan")
		assert.Contains(t, readKnob(t, filepath.Dir(f.summary), "summary"), html.EscapeString(want))
		assert.Contains(t, readKnob(t, f.k, "body.txt"), "is not authorized", "全文は stream をそのまま持つ")
		f.public()
	})

	t.Run("壊れた stream でも plan の失敗の種類は変わらない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIPlanNoLock + ".rc": "1", stepCIPlanNoLock + ".out": "{\"@level\":\"error\" broken\n"})
		require.Error(t, f.all(ciModePlan, "identity"))
		require.ErrorIs(t, f.errs["ci-plan"], errPlanFailed)
		assert.Contains(t, f.stdout.String(), "診断: count=0; exit=1\n")
		assert.Contains(t, f.stdout.String(), "診断: masked=1\n")
		f.public()
	})

	t.Run("人の読む差分を全文に足す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIShowText + ".out": "Terraform will perform the following actions\n"})
		require.NoError(t, f.all(ciModePlan, "identity"))
		assert.Contains(t, f.calls(), stepCIShowText+" identity profile=tabp-admin-ci-plan region= init= plan= show=")
		assert.Contains(t, readKnob(t, f.k, "body.txt"), "Terraform will perform the following actions")
		assert.NotContains(t, f.stdout.String(), "Terraform will perform")
	})

	t.Run("診断は plan が書いた区間からだけ読み、init の行を数えない", func(t *testing.T) {
		t.Parallel()
		initErr := `{"@level":"error","type":"diagnostic","diagnostic":{"severity":"error","summary":"Error acquiring the state lock"}}` + "\n"
		f := newFlow(t, map[string]string{stepCIInit + ".out": initErr, stepCIPlanNoLock + ".rc": "1", stepCIPlanNoLock + ".out": planLog})
		require.Error(t, f.all(ciModePlan, "identity"))
		assert.Contains(t, f.stdout.String(), "診断: count=0; exit=1\n")
		assert.NotContains(t, f.stdout.String(), "summary=")
	})

	t.Run("人の読む差分を足せなければ、そのことを1行出して plan の判定は変えない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIShowText + ".rc": "1"})
		require.NoError(t, f.all(ciModePlan, "identity"))
		assert.Contains(t, f.stdout.String(), "⚠️ 人の読む差分を全文に足せません\n")
	})
}

func Test_changeList(t *testing.T) {
	t.Parallel()

	t.Run("一覧が空なら、変わる resource が無いと書く", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "変わる resource はありません\n", changeList(nil))
	})

	t.Run("件数と、1件ずつ字下げした行を書く", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "変わる resource（2 件）:\n  create a.b\n  delete a.c\n", changeList([]string{"create a.b", "delete a.c"}))
	})
}

func Test_ciPermissionsStep(t *testing.T) {
	t.Parallel()

	prepared := func(t *testing.T, mutate func(*ciState)) *flow {
		t.Helper()
		f := newFlow(t, nil)
		require.NoError(t, f.step("ci-prepare", "-mode", ciModePlan, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "tabp-admin-ci-plan", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		s, err := loadCIState(f.state)
		require.NoError(t, err)
		s.Done = append(s.Done, stagePolicy)
		if mutate != nil {
			mutate(&s)
		}
		require.NoError(t, s.save(f.state))
		return f
	}

	for name, mutate := range map[string]func(*ciState){
		"Policy の段が終わっていない": func(s *ciState) { s.Done = slices.DeleteFunc(s.Done, func(d string) bool { return d == stagePolicy }) },
		"前の段が失敗している":        func(s *ciState) { s.Stage = stagePolicy },
	} {
		t.Run(name+"なら、bootstrap-check を起動せず、段の失敗も残さない", func(t *testing.T) {
			t.Parallel()
			f := prepared(t, mutate)
			got, err := ciPermissionsStep([]string{"-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(t, `{}`)}, f.d, &f.stdout)
			require.NoError(t, err)
			assert.Equal(t, "前の段が終わっていないので権限を評価しません", got)
			assert.NotContains(t, f.calls(), stepCIPermissions)
			s, err := loadCIState(f.state)
			require.NoError(t, err)
			assert.NotContains(t, s.Done, stagePermissions)
		})
	}

	for name, c := range map[string]struct {
		knobs       map[string]string
		want        error
		established bool
	}{
		"終了コード 1 は判定":     {map[string]string{stepCIPermissions + ".rc": "1"}, errCIPermissions, true},
		"終了コード 2 は評価できない": {map[string]string{stepCIPermissions + ".rc": "2"}, errCIPermissionsRun, false},
	} {
		t.Run(name+"として permissions の段の失敗を残す", func(t *testing.T) {
			t.Parallel()
			f := prepared(t, nil)
			tool, _ := fakeFlow(t, c.knobs)
			f.d.tool = tool
			_, err := ciPermissionsStep([]string{"-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(t, `{}`)}, f.d, &f.stdout)
			require.ErrorIs(t, err, c.want)
			s, lerr := loadCIState(f.state)
			require.NoError(t, lerr)
			assert.Equal(t, stagePermissions, s.Stage)
			assert.Equal(t, c.established, s.Established)
			assert.NotContains(t, s.Done, stagePermissions)
		})
	}

	t.Run("bootstrap-check が無ければ、評価できなかったとして permissions の段の失敗を残す", func(t *testing.T) {
		t.Parallel()
		f := prepared(t, nil)
		f.d.tool = tooltest.Missing
		_, err := ciPermissionsStep([]string{"-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(t, `{}`)}, f.d, &f.stdout)
		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.Equal(t, 2, exitCode(err))
		s, lerr := loadCIState(f.state)
		require.NoError(t, lerr)
		assert.Equal(t, stagePermissions, s.Stage)
		assert.False(t, s.Established)
	})

	t.Run("成功すれば permissions の段を終わりに残す", func(t *testing.T) {
		t.Parallel()
		f := prepared(t, nil)
		got, err := ciPermissionsStep([]string{"-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(t, `{}`)}, f.d, &f.stdout)
		require.NoError(t, err)
		assert.Equal(t, "✅ CI の role の権限が表と一致しました", got)
		s, err := loadCIState(f.state)
		require.NoError(t, err)
		assert.Contains(t, s.Done, stagePermissions)
		assert.Empty(t, s.Stage)
	})

	t.Run("権限の段を要らない入口の state なら errUsage", func(t *testing.T) {
		t.Parallel()
		f := prepared(t, func(s *ciState) { s.Permissions = false })
		_, err := ciPermissionsStep([]string{"-state", f.state, "-work", "tmp/ci-permissions", "-decl", fileWith(t, `{}`)}, f.d, &f.stdout)
		require.ErrorIs(t, err, errUsage)
		assert.NotContains(t, f.calls(), stepCIPermissions)
	})

	for name, args := range map[string][]string{
		"-work が無い": {"-state", "s", "-decl", "d"},
		"-decl が無い": {"-state", "s", "-work", "w"},
		"余分な引数がある":  {"-state", "s", "-work", "w", "-decl", "d", "x"},
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()
			_, err := ciPermissionsStep(args, testDeps(nil), &bytes.Buffer{})
			require.ErrorIs(t, err, errUsage)
		})
	}

	t.Run("state を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := ciPermissionsStep([]string{"-state", filepath.Join(t.TempDir(), "none.json"), "-work", "w", "-decl", "d"}, testDeps(nil), &bytes.Buffer{})
		require.ErrorIs(t, err, errCIState)
	})
}

func Test_ciRunPermissions(t *testing.T) {
	t.Parallel()

	state := func(t *testing.T) ciState {
		t.Helper()
		return ciState{Project: "tabp", Region: "ap-northeast-1", Profile: "tabp-admin-ci-plan", JSON: fileWith(t, `{"resource_changes":[]}`)}
	}
	decl := func(t *testing.T) string {
		t.Helper()
		return fileWith(t, `{"policy_plan":{}}`)
	}

	t.Run("plan の JSON と宣言を tmp/ の下の作業ディレクトリへ写し、project と region を operand で渡し、出力をそのまま出す", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, map[string]string{stepCIPermissions + ".out": "# S3 と IAM: ok 28 件、NG 0 件\n"})
		root := t.TempDir()
		var out bytes.Buffer
		require.NoError(t, ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: root, environ: []string{"PATH=" + os.Getenv("PATH"), "AWS_ACCESS_KEY_ID=outer"}}, &out, "tmp/ci-permissions", decl(t)))
		assert.Equal(t, "tabp ap-northeast-1\n", readKnob(t, k, "permissions.args"))
		assert.JSONEq(t, `{"resource_changes":[]}`, readKnob(t, k, "permissions.plan"))
		assert.JSONEq(t, `{"policy_plan":{}}`, readKnob(t, k, "permissions.decl"))
		pwd := strings.TrimSpace(readKnob(t, k, "permissions.pwd"))
		rootReal, err := filepath.EvalSymlinks(root)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(pwd, filepath.Join(rootReal, "tmp", "ci-permissions", "permissions-")), pwd)
		assert.NoDirExists(t, pwd, "作業ディレクトリは消す")
		assert.Contains(t, readKnob(t, k, "calls.log"), stepCIPermissions+" "+filepath.Base(pwd)+" profile=tabp-admin-ci-plan ")
		assert.Equal(t, "# S3 と IAM: ok 28 件、NG 0 件\n", out.String())
	})

	t.Run("静的な資格情報を外し、plan の role の profile だけを渡す", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		environ := []string{"PATH=" + os.Getenv("PATH"), "AWS_ACCESS_KEY_ID=outer", "AWS_SECRET_ACCESS_KEY=s", "AWS_SESSION_TOKEN=t", "AWS_CONFIG_FILE=/x", "AWS_PROFILE=outer"}
		require.NoError(t, ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir(), environ: environ}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t)))
		env := strings.Split(readKnob(t, k, "permissions.env"), "\n")
		for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CONFIG_FILE"} {
			assert.False(t, slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, name+"=") }), name)
		}
		assert.Contains(t, env, "AWS_PROFILE=tabp-admin-ci-plan")
		assert.NotContains(t, env, "AWS_PROFILE=outer")
	})

	t.Run("子の stdout と stderr の12桁の数字を伏せてから出す", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".out": "out 123456789012\n", stepCIPermissions + ".stderr": "err 123456789012\n", stepCIPermissions + ".rc": "1"})
		var out, stderr bytes.Buffer
		err := ciRunPermissions(state(t), deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &out, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissions)
		assert.Equal(t, "out <account>\n", out.String())
		assert.Equal(t, "err <account>\n", stderr.String())
	})

	t.Run("子が書いた aws の error の文は全文へ足し、ログには在ることだけを出し、判定は子の終了コードのまま", func(t *testing.T) {
		t.Parallel()
		body := "An error occurred (ValidationError) when calling the SimulateCustomPolicy operation: bad arn:aws:iam::123456789012:role/r\n"
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".out": "NG  x（呼び出しが失敗: kind=cli; operation=SimulateCustomPolicy; code=ValidationError）\n", stepCIPermissions + ".rc": "1", "permissions.detail": body})
		s := state(t)
		s.Out = fileWith(t, "head\n")
		var out, stderr bytes.Buffer
		err := ciRunPermissions(s, deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &out, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissions)
		assert.Empty(t, stderr.String())
		raw, rerr := os.ReadFile(s.Out)
		require.NoError(t, rerr)
		assert.Equal(t, "head\nbootstrap-check の aws の error の文:\n"+body, string(raw))
		assert.Equal(t, "NG  x（呼び出しが失敗: kind=cli; operation=SimulateCustomPolicy; code=ValidationError）\nbootstrap-check の aws の error の文は全文にあります\n", out.String())
		assert.NotContains(t, out.String(), "arn:")
	})

	t.Run("子が一致で終わり、aws の error の文を全文へ足せなければ、評価できなかったとして終了コード 2 で、パスを出さない", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{"permissions.detail": "x\n"})
		s := state(t)
		s.Out = filepath.Join(t.TempDir(), "none", "o.txt")
		err := ciRunPermissions(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		require.ErrorIs(t, err, errPermissionsDetail)
		assert.NotContains(t, err.Error(), "none")
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("子が不一致で終わり、aws の error の文を全文へ足せなければ、不一致の判定を残して終了コード 1", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".rc": "1", "permissions.detail": "x\n"})
		s := state(t)
		s.Out = filepath.Join(t.TempDir(), "none", "o.txt")
		err := ciRunPermissions(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissions)
		require.ErrorIs(t, err, errPermissionsDetail)
		assert.NotErrorIs(t, err, errCIPermissionsRun)
		assert.Equal(t, 1, exitCode(err))
	})

	t.Run("子が評価できずに終わっても、aws の error の文は全文へ足し、終了コード 2 を保つ", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".rc": "2", "permissions.detail": "x\n"})
		s := state(t)
		s.Out = fileWith(t, "head\n")
		err := ciRunPermissions(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		assert.NotErrorIs(t, err, errPermissionsDetail)
		assert.Equal(t, 2, exitCode(err))
		raw, rerr := os.ReadFile(s.Out)
		require.NoError(t, rerr)
		assert.Equal(t, "head\nbootstrap-check の aws の error の文:\nx\n", string(raw))
	})

	t.Run("子が評価できずに終わり、aws の error の文を全文へ足せなければ、両方を残して終了コード 2 で、その文をどこにも出さない", func(t *testing.T) {
		t.Parallel()
		body := "An error occurred (ValidationError) when calling the X operation: ContextKeyValues=secret-ctx arn:aws:iam::123456789012:role/r\n"
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".out": "公開の行\n", stepCIPermissions + ".rc": "2", "permissions.detail": body})
		s := state(t)
		s.Out = filepath.Join(t.TempDir(), "none", "o.txt")
		var out, stderr bytes.Buffer
		err := ciRunPermissions(s, deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &out, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		require.ErrorIs(t, err, errPermissionsDetail)
		assert.Equal(t, 2, exitCode(err))
		assert.Equal(t, "公開の行\n", out.String())
		assert.Empty(t, stderr.String())
		assert.Equal(t, errors.Join(xerrors.Wrapf(errCIPermissionsRun, "bootstrap-check の終了コード %d", 2), errPermissionsDetail).Error(), err.Error())
	})

	t.Run("全文だけが無ければ、作らずに errPermissionsDetail を足し、その文をどこにも出さない", func(t *testing.T) {
		t.Parallel()
		body := "An error occurred (ValidationError) when calling the X operation: ContextKeyValues=secret-ctx arn:aws:iam::123456789012:role/r\n"
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".out": "公開の行\n", "permissions.detail": body})
		s := state(t)
		s.Out = filepath.Join(t.TempDir(), "o.txt")
		var out, stderr bytes.Buffer
		err := ciRunPermissions(s, deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &out, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		require.ErrorIs(t, err, errPermissionsDetail)
		assert.Equal(t, 2, exitCode(err))
		assert.NoFileExists(t, s.Out)
		assert.Equal(t, "公開の行\n", out.String())
		assert.Empty(t, stderr.String())
		assert.Equal(t, errors.Join(errCIPermissionsRun, errPermissionsDetail).Error(), err.Error())
	})

	t.Run("子がシグナルで終われば、評価できなかったとして errCIPermissionsRun で終了コード 2", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".signal": ""})
		err := ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("bootstrap-check を組み立てられなければ、評価できなかったとして終了コード 2", func(t *testing.T) {
		t.Parallel()
		err := ciRunPermissions(state(t), deps{tool: command, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		assert.Equal(t, 2, exitCode(err))
	})

	for name, c := range map[string]struct {
		mutate func(*ciState)
		want   error
	}{
		"project の形が違う": {func(s *ciState) { s.Project = "-x" }, errToken},
		"region の形が違う":  {func(s *ciState) { s.Region = "--region=x" }, errRegionMalformed},
	} {
		t.Run(name+"なら、bootstrap-check を起動しない", func(t *testing.T) {
			t.Parallel()
			tool, k := fakeFlow(t, nil)
			s := state(t)
			c.mutate(&s)
			err := ciRunPermissions(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
			require.ErrorIs(t, err, c.want)
			assert.Equal(t, 2, exitCode(err))
			assert.Empty(t, readKnob(t, k, "calls.log"))
		})
	}

	t.Run("作業ディレクトリが tmp/ の外なら errUsage", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		err := ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "../x", decl(t))
		require.ErrorIs(t, err, errUsage)
		assert.Empty(t, readKnob(t, k, "calls.log"))
	})

	t.Run("宣言が無ければ、起動せずに評価できない", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		err := ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", filepath.Join(t.TempDir(), "none.json"))
		require.ErrorIs(t, err, errCIPermissionsRun)
		assert.Equal(t, 2, exitCode(err))
		assert.Empty(t, readKnob(t, k, "calls.log"))
	})

	t.Run("plan の JSON が無ければ、起動せずに評価できない", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		s := state(t)
		s.JSON = filepath.Join(t.TempDir(), "none.json")
		err := ciRunPermissions(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
		require.ErrorIs(t, err, errCIPermissionsRun)
		assert.Equal(t, 2, exitCode(err))
		assert.Empty(t, readKnob(t, k, "calls.log"))
	})

	for name, c := range map[string]struct {
		rc   string
		want error
		code int
	}{
		"終了コード 1 は errCIPermissions で、終了コード 1":     {"1", errCIPermissions, 1},
		"終了コード 2 は errCIPermissionsRun で、終了コード 2":  {"2", errCIPermissionsRun, 2},
		"知らない終了コードは errCIPermissionsRun で、終了コード 2": {"3", errCIPermissionsRun, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tool, _ := fakeFlow(t, map[string]string{stepCIPermissions + ".rc": c.rc})
			err := ciRunPermissions(state(t), deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-permissions", decl(t))
			require.ErrorIs(t, err, c.want)
			assert.Equal(t, c.code, exitCode(err))
		})
	}
}

const closeRemoved = "removed {\n  from = module.state_backend_log_archive\n\n  lifecycle {\n    destroy = false\n  }\n}\n"

const closeHeld = `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed"}]}]}}}, "resource_changes": [{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}}]}`

const closeCIMk = `define CI_PLAN
endef

.PHONY: ci-plan-log-archive-identity ## x
ci-plan-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,plan)
ci-plan-log-archive-identity:
	@$(call CI_PLAN,log-archive,identity)
`

const closeBranches = `{"deploy": [{"branch": "admin", "env": "admin", "from": ["release/"]}, {"branch": "log-archive", "env": "log-archive", "from": ["release/"]}, {"branch": "production", "release_base": true}], "lines": {"release": "release/", "hotfix": "hotfix/"}, "line_version": "v<major>.<minor>.<patch>", "revert": "revert/"}`

const closeOtherChecks = `{"checks": [{"name": "go-test", "workflow": "go-test.yaml", "paths": [], "scope": "tree", "required": true}]}`

const closeChecks = `{"checks": [{"name": "terraform-plan-log-archive", "workflow": "terraform-plan-log-archive.yaml", "paths": ["env/**"], "scope": "tree", "required": true, "plan_env": "log-archive", "contexts": ["plan-log-archive-identity"]}]}`

// closeDeps は、closeRepo の木を読む deps。
func closeDeps(t *testing.T) deps {
	t.Helper()
	return deps{stderr: &bytes.Buffer{}, root: closeRepo(t, "")}
}

// closeState は、Policy の段まで終えた root（env-identity）の plan の入口の state を書き、その path と、body を管理アカウントの
// identity root の main.tf に持つ木の deps を返す。
func closeState(t *testing.T, root, body, plan string, mutate func(*ciState)) (string, deps) {
	t.Helper()
	dir := t.TempDir()
	s := ciState{Mode: ciModePlan, Root: root, Dir: dir, Out: filepath.Join(dir, "out.txt"), JSON: filepath.Join(dir, "plan.json"), Close: true,
		Done: []string{stagePrepare, stageInit, stagePlan, stagePolicy}}
	if root == "admin-identity" {
		s.Permissions = true
		s.Done = append(s.Done, stagePermissions)
	}
	if mutate != nil {
		mutate(&s)
	}
	require.NoError(t, os.WriteFile(s.JSON, []byte(plan), 0o600))
	statePath := filepath.Join(dir, "state.json")
	require.NoError(t, s.save(statePath))
	return statePath, deps{stderr: &bytes.Buffer{}, root: closeRepo(t, body)}
}

func Test_closeRequired(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		mode, root, management string
		want                   bool
	}{
		"identity root の plan":       {ciModePlan, "identity", "admin", true},
		"管理アカウントの env を読まない plan":    {ciModePlan, "identity", "", true},
		"identity root の apply":      {ciModeApply, "identity", "admin", true},
		"管理アカウントの env を決められない apply": {ciModeApply, "identity", "", false},
		"identity root の drift":      {ciModeDrift, "identity", "admin", false},
		"identity root の local":      {ciModeLocal, "identity", "admin", false},
		"workload root の plan":       {ciModePlan, "workload", "admin", false},
		"workload root の apply":      {ciModeApply, "workload", "admin", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, closeRequired(c.mode, c.root, c.management))
		})
	}
}

func Test_ciBootstrapCloseStep(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*ciState){
		"Policy の段が終わっていない": func(s *ciState) { s.Done = []string{stagePrepare, stageInit, stagePlan} },
		"前の段が失敗している":        func(s *ciState) { s.Stage = stagePolicy },
		"権限の段が終わっていない": func(s *ciState) {
			s.Permissions = true
			s.Done = []string{stagePrepare, stageInit, stagePlan, stagePolicy}
		},
	} {
		t.Run(name+"なら判定せず、段の失敗も残さない", func(t *testing.T) {
			t.Parallel()
			statePath, d := closeState(t, "log-archive-identity", closeRemoved, `{`, mutate)
			before, err := loadCIState(statePath)
			require.NoError(t, err)
			var out bytes.Buffer
			got, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &out)
			require.NoError(t, err)
			assert.Equal(t, "前の段が終わっていないので立ち上げを閉じる順序を判定しません", got)
			assert.Empty(t, out.String())
			s, err := loadCIState(statePath)
			require.NoError(t, err)
			assert.Equal(t, before, s)
		})
	}

	t.Run("state を読めなければ判定しない", func(t *testing.T) {
		t.Parallel()
		_, err := ciBootstrapCloseStep([]string{"-state", filepath.Join(t.TempDir(), "absent.json")}, closeDeps(t), &bytes.Buffer{})
		require.ErrorIs(t, err, errCIState)
	})

	t.Run("判定の失敗を state に残せなければ、判定の失敗に保存の失敗を足して返す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, func(s *ciState) { s.PlanChanged = true })
		dir := filepath.Dir(statePath)
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		_, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrOrder)
		require.ErrorIs(t, err, fs.ErrPermission)
	})

	t.Run("順序を満たしても state に残せなければ失敗を返す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		dir := filepath.Dir(statePath)
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		_, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.ErrorIs(t, err, fs.ErrPermission)
	})

	t.Run("権限の段が終わった管理アカウントの入口は判定する", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "", `{"resource_changes": []}`, nil)
		got, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.NoError(t, err)
		assert.Contains(t, got, "admin を手放す removed block はありません")
	})

	t.Run("順序を満たせば段を終わりに残す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		var out bytes.Buffer
		got, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &out)
		require.NoError(t, err)
		assert.Equal(t, "✅ 立ち上げを閉じる順序を満たします（removed block 1 件）", got)
		assert.Contains(t, out.String(), "module.state_backend_log_archive → log-archive の module.state_backend（変更の無い resource 1 件）")
		s, err := loadCIState(statePath)
		require.NoError(t, err)
		assert.Contains(t, s.Done, stageClose)
		assert.Empty(t, s.Stage)
	})

	t.Run("plan が変更を含めば判定として段の失敗を残し、終了コードは 1", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, func(s *ciState) { s.PlanChanged = true })
		_, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrOrder)
		assert.Equal(t, 1, exitCode(err))
		s, lerr := loadCIState(statePath)
		require.NoError(t, lerr)
		assert.Equal(t, stageClose, s.Stage)
		assert.True(t, s.Established)
		assert.NotContains(t, s.Done, stageClose)
	})

	t.Run("管理アカウントの identity root を読めなければ、判定に届いていないとして段の失敗を残し、終了コードは 2", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", "removed {\n", closeHeld, nil)
		_, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
		assert.Equal(t, 2, exitCode(err))
		s, lerr := loadCIState(statePath)
		require.NoError(t, lerr)
		assert.Equal(t, stageClose, s.Stage)
		assert.False(t, s.Established)
	})

	t.Run("段を要らない入口の state なら errUsage", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, func(s *ciState) { s.Close = false })
		_, err := ciBootstrapCloseStep([]string{"-state", statePath}, d, &bytes.Buffer{})
		require.ErrorIs(t, err, errUsage)
	})

	for name, args := range map[string][]string{
		"-state が無い": {},
		"余分な引数がある":   {"-state", "s", "x"},
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()
			_, err := ciBootstrapCloseStep(args, deps{stderr: &bytes.Buffer{}}, &bytes.Buffer{})
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_ciRunBootstrapClose(t *testing.T) {
	t.Parallel()

	load := func(t *testing.T, statePath string) ciState {
		t.Helper()
		s, err := loadCIState(statePath)
		require.NoError(t, err)
		return s
	}

	t.Run("removed block が無ければ、読んだファイルと removed block の数を添えて対象なしで通る", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", "", closeHeld, nil)
		got, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.NoError(t, err)
		assert.Equal(t, "✅ log-archive を手放す removed block はありません（admin の identity root の .tf 1 件、removed block 0 件を読みました）", got)
	})

	t.Run("別の env を手放す removed block だけなら、変更を含むメンバーの plan でも順序を判定せずに対象なしで通る", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "security-identity", closeRemoved, closeHeld, func(s *ciState) { s.PlanChanged = true })
		require.NoError(t, os.MkdirAll(filepath.Join(d.root, "env", "security", "identity"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "security", "identity", "main.tf"), nil, 0o600))
		got, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.NoError(t, err)
		assert.Equal(t, "✅ security を手放す removed block はありません（admin の identity root の .tf 1 件、removed block 1 件を読みました）", got)
	})

	t.Run("取り込んだ module の resource を持たない plan は落ち、診断の行を出す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, `{"resource_changes": []}`, nil)
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrOrder)
		assert.Equal(t, "state に bootstrap の構成物がありません（取り込みの前）。作成 0 件、削除 0 件\nmodule.state_backend_log_archive → log-archive の module.state_backend（変更の無い resource 0 件）\n", out.String())
	})

	t.Run("診断の行を書けなければ、判定の失敗に書き込みの失敗を足して返す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, `{"resource_changes": []}`, nil)
		_, err := ciRunBootstrapClose(load(t, statePath), d, failingWriter{})
		require.ErrorIs(t, err, bootstrapclose.ErrOrder)
		require.ErrorIs(t, err, errWrite)
	})

	t.Run("判定が通っても診断の行を書けなければ失敗にする", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		_, err := ciRunBootstrapClose(load(t, statePath), d, failingWriter{})
		require.ErrorIs(t, err, errWrite)
	})

	t.Run("メンバーの plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		s := load(t, statePath)
		require.NoError(t, os.Remove(s.JSON))
		_, err := ciRunBootstrapClose(s, d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
		assert.Contains(t, err.Error(), "plan の JSON を読めません")
	})

	for name, mutate := range map[string]func(t *testing.T, root string){
		"root の宣言が無い": func(t *testing.T, root string) {
			require.NoError(t, os.Remove(filepath.Join(root, bootstrapclose.DeclFile)))
		},
		"root の宣言が壊れている": func(t *testing.T, root string) {
			require.NoError(t, os.WriteFile(filepath.Join(root, bootstrapclose.DeclFile), []byte("{"), 0o600))
		},
		"管理アカウントの identity root が無い": func(t *testing.T, root string) {
			r, err := os.OpenRoot(root)
			require.NoError(t, err)
			defer func() { _ = r.Close() }()
			require.NoError(t, r.RemoveAll(filepath.Join("env", "admin")))
		},
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
			mutate(t, d.root)
			_, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
			require.ErrorIs(t, err, bootstrapclose.ErrInput)
			assert.Equal(t, 2, exitCode(err))
		})
	}

	t.Run("リポジトリ直下を開けなければ読めない", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		d.root = filepath.Join(d.root, "absent")
		_, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})

	t.Run("リポジトリ直下の外を指す symlink の .tf は読まない", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", "", closeHeld, nil)
		outside := filepath.Join(t.TempDir(), "outside.tf")
		require.NoError(t, os.WriteFile(outside, []byte(closeRemoved), 0o600))
		require.NoError(t, os.Symlink(outside, filepath.Join(d.root, "env", "admin", "identity", "outside.tf")))
		_, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})

	t.Run("root の名前を env と root に分けられなければ state を読めない", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "log-archive-identity", closeRemoved, closeHeld, nil)
		s := load(t, statePath)
		s.Root = "identity"
		_, err := ciRunBootstrapClose(s, d, &bytes.Buffer{})
		require.ErrorIs(t, err, errCIState)
	})

	t.Run("取り込みの前のメンバーの plan が作成を含めば、順序の前に落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"resource_changes": [{"address": "module.state_backend.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["create"]}}]}`
		statePath, d := closeState(t, "log-archive-identity", "", plan, nil)
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrFirstImport)
		assert.Equal(t, 1, exitCode(err))
		assert.Equal(t, "state に bootstrap の構成物がありません（取り込みの前）。作成 1 件、削除 0 件\n", out.String())
	})

	adminPlan := `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed"}]}]}}}, "resource_changes": []}`

	t.Run("管理アカウントの plan は、メンバーの構成物が import に無ければ removed block が無くても落ちる", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "", adminPlan, nil)
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrImports)
		assert.Equal(t, 1, exitCode(err))
		assert.Equal(t, "log-archive: 管理アカウントの state のメンバーの構成物 1 件のうち、env/log-archive/identity の import block に無いもの 1 件\n", out.String())
	})

	t.Run("管理アカウントの plan は、メンバーの構成物がすべて import に在れば通る", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "", adminPlan, nil)
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "log-archive", "identity", "imports.tf"), []byte("import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"), 0o600))
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.NoError(t, err)
		assert.Equal(t, "log-archive: 管理アカウントの state のメンバーの構成物 1 件のうち、env/log-archive/identity の import block に無いもの 0 件\n"+
			"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件\n", out.String())
	})

	t.Run("管理アカウントの plan は、取り込みの行と削除の行と手放す env の行を、この順に出す", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", closeRemoved, adminPlan, nil)
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "log-archive", "identity", "imports.tf"), []byte("import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"), 0o600))
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.NoError(t, err)
		assert.Equal(t, "log-archive: 管理アカウントの state のメンバーの構成物 1 件のうち、env/log-archive/identity の import block に無いもの 0 件\n"+
			"メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件\n"+
			"log-archive のメンバーの plan は検査 terraform-plan-log-archive で gate に数えられます（env/admin/identity/main.tf）\n", out.String())
	})

	t.Run("管理アカウントの plan は、メンバーの構成物を削除すれば、手放しの順序の前に落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed"}]}]}}}, ` +
			`"resource_changes": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`
		statePath, d := closeState(t, "admin-identity", closeRemoved, plan, nil)
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "log-archive", "identity", "imports.tf"), []byte("import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"), 0o600))
		require.NoError(t, os.Remove(filepath.Join(d.root, checksdecl.File)))
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrMemberDelete)
		assert.Equal(t, 1, exitCode(err))
		assert.Equal(t, "log-archive: 管理アカウントの state のメンバーの構成物 1 件のうち、env/log-archive/identity の import block に無いもの 0 件\n"+
			"メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 0 件\n", out.String())
	})

	t.Run("管理アカウントの plan は、removed block が無くても、メンバーの構成物の削除があれば落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed"}]}]}}}, ` +
			`"resource_changes": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`
		statePath, d := closeState(t, "admin-identity", "", plan, nil)
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "log-archive", "identity", "imports.tf"), []byte("import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"), 0o600))
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrMemberDelete)
		assert.Equal(t, 1, exitCode(err))
		assert.Equal(t, "log-archive: 管理アカウントの state のメンバーの構成物 1 件のうち、env/log-archive/identity の import block に無いもの 0 件\n"+
			"メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 0 件\n", out.String())
	})

	t.Run("管理アカウントの apply は、当てる直前の plan のメンバーの構成物の削除で落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed"}]}]}}}, ` +
			`"resource_changes": [{"address": "module.state_backend_log_archive.module.s3.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["delete"]}}]}`
		statePath, d := closeState(t, "admin-identity", "", plan, nil)
		s := load(t, statePath)
		s.Mode = ciModeApply
		s.Permissions = false
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(s, d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrMemberDelete)
		assert.Equal(t, 1, exitCode(err))
		assert.Equal(t, "メンバーの bootstrap の構成物の削除 1 件、その module の外への移動 0 件\n", out.String())
	})

	// import block が無く、gate の宣言も無い木。plan の入口なら取り込みの書き漏れで落ちる。
	applyOnlyDelete := func(t *testing.T, mode string) (string, error) {
		t.Helper()
		statePath, d := closeState(t, "admin-identity", closeRemoved, adminPlan, nil)
		require.NoError(t, os.Remove(filepath.Join(d.root, checksdecl.File)))
		s := load(t, statePath)
		s.Mode = mode
		s.Permissions = mode == ciModePlan
		var out bytes.Buffer
		got, err := ciRunBootstrapClose(s, d, &out)
		return got + "\n" + out.String(), err
	}

	t.Run("管理アカウントの apply は、取り込みの書き漏れと手放しの順序を見ず、削除が無ければ通る", func(t *testing.T) {
		t.Parallel()
		got, err := applyOnlyDelete(t, ciModeApply)
		require.NoError(t, err)
		assert.Equal(t, "✅ 当てる直前の plan に、メンバーの bootstrap の構成物の削除と移動はありません\nメンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件\n", got)
	})

	t.Run("同じ木の管理アカウントの plan は、取り込みの書き漏れで落ちる", func(t *testing.T) {
		t.Parallel()
		_, err := applyOnlyDelete(t, ciModePlan)
		require.ErrorIs(t, err, bootstrapclose.ErrImports)
	})

	t.Run("import を足した同じ木の管理アカウントの plan は、gate の宣言を読めずに落ちる", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", closeRemoved, adminPlan, nil)
		require.NoError(t, os.WriteFile(filepath.Join(d.root, "env", "log-archive", "identity", "imports.tf"), []byte("import {\n  to = module.state_backend.module.s3.aws_s3_bucket.this\n  id = \"b\"\n}\n"), 0o600))
		require.NoError(t, os.Remove(filepath.Join(d.root, checksdecl.File)))
		_, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
		assert.Contains(t, err.Error(), checksdecl.File)
	})

	t.Run("管理アカウントの apply は removed block を読まないので、読めない removed block があっても削除と移動だけで判定する", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "removed {\n", `{"resource_changes": []}`, nil)
		s := load(t, statePath)
		s.Mode = ciModeApply
		s.Permissions = false
		_, err := ciRunBootstrapClose(s, d, &bytes.Buffer{})
		require.NoError(t, err)
		s.Mode = ciModePlan
		_, err = ciRunBootstrapClose(s, d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})

	t.Run("管理アカウントの apply は、メンバーの構成物の module の外への移動でも落ちる", func(t *testing.T) {
		t.Parallel()
		plan := `{"prior_state": {"values": {"root_module": {"child_modules": [{"resources": [{"address": "module.state_backend_log_archive.aws_s3_bucket.this", "mode": "managed"}]}]}}}, ` +
			`"resource_changes": [{"address": "module.sbd.aws_s3_bucket.this", "previous_address": "module.state_backend_log_archive.aws_s3_bucket.this", "mode": "managed", "change": {"actions": ["no-op"]}}]}`
		statePath, d := closeState(t, "admin-identity", "", plan, nil)
		s := load(t, statePath)
		s.Mode = ciModeApply
		s.Permissions = false
		var out bytes.Buffer
		_, err := ciRunBootstrapClose(s, d, &out)
		require.ErrorIs(t, err, bootstrapclose.ErrMemberDelete)
		assert.Equal(t, "メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 1 件\n", out.String())
	})

	t.Run("管理アカウントの plan の JSON を読めなければ読めない", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "", `{`, nil)
		_, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})

	t.Run("管理アカウントの plan は、手放す env のメンバーの plan が gate に数えられれば通る", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", closeRemoved, `{"resource_changes": []}`, nil)
		var out bytes.Buffer
		got, err := ciRunBootstrapClose(load(t, statePath), d, &out)
		require.NoError(t, err)
		assert.Equal(t, "✅ 立ち上げを閉じる順序を満たします（removed block 1 件）", got)
		assert.Equal(t, "メンバーの bootstrap の構成物の削除 0 件、その module の外への移動 0 件\n"+
			"log-archive のメンバーの plan は検査 terraform-plan-log-archive で gate に数えられます（env/admin/identity/main.tf）\n", out.String())
	})

	t.Run("管理アカウントの plan は、removed block が無ければ宣言を読まずに対象なしで通る", func(t *testing.T) {
		t.Parallel()
		statePath, d := closeState(t, "admin-identity", "", `{"resource_changes": []}`, nil)
		require.NoError(t, os.Remove(filepath.Join(d.root, checksdecl.File)))
		got, err := ciRunBootstrapClose(load(t, statePath), d, &bytes.Buffer{})
		require.NoError(t, err)
		assert.Contains(t, got, "removed block 0 件")
	})
}

func Test_ciCloseManagement(t *testing.T) {
	t.Parallel()

	targets := []bootstrapclose.Target{{From: "module.state_backend_log_archive", File: "env/admin/identity/main.tf", Env: "log-archive", Usecase: "state-backend"}}
	repoWith := func(t *testing.T, without string, override map[string]string) string {
		t.Helper()
		root := closeRepo(t, closeRemoved)
		if without != "" {
			require.NoError(t, os.Remove(filepath.Join(root, without)))
		}
		for name, text := range override {
			require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(text), 0o600))
		}
		return root
	}

	t.Run("Target が無ければ宣言を読まずに対象なし", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		lines, err := ciCloseManagement(os.DirFS(root), root, closeDecl, nil)
		require.NoError(t, err)
		assert.Empty(t, lines)
	})

	t.Run("メンバーの plan が gate に数えられなければ、その env を挙げて判定として落ちる", func(t *testing.T) {
		t.Parallel()
		root := repoWith(t, "", map[string]string{checksdecl.File: closeOtherChecks})
		lines, err := ciCloseManagement(os.DirFS(root), root, closeDecl, targets)
		require.ErrorIs(t, err, bootstrapclose.ErrUncounted)
		assert.Contains(t, err.Error(), "log-archive（")
		assert.Empty(t, lines)
		assert.Equal(t, 1, exitCode(err))
	})

	for name, c := range map[string]struct {
		without  string
		override map[string]string
		want     error
	}{
		"checks.json が無い":     {checksdecl.File, nil, nil},
		"checks.json を読めない":   {"", map[string]string{checksdecl.File: `{`}, checksdecl.ErrDecl},
		"ci.mk が無い":           {cientry.Makefile, nil, nil},
		"ci.mk を読めない":         {"", map[string]string{cientry.Makefile: "x\n"}, cientry.ErrParse},
		"branches.json が無い":   {branchdecl.File, nil, nil},
		"branches.json を読めない": {"", map[string]string{branchdecl.File: `{`}, nil},
	} {
		t.Run(name+"なら判定に届かない", func(t *testing.T) {
			t.Parallel()
			root := repoWith(t, c.without, c.override)
			_, err := ciCloseManagement(os.DirFS(root), root, closeDecl, targets)
			require.ErrorIs(t, err, bootstrapclose.ErrInput)
			if c.want != nil {
				require.ErrorIs(t, err, c.want)
			}
			assert.Equal(t, 2, exitCode(err))
		})
	}
}

func Test_permissionsRequired(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		mode, env, root string
		want            bool
	}{
		"管理アカウントの identity root の plan": {ciModePlan, "admin", "identity", true},
		"apply の入口":      {ciModeApply, "admin", "identity", false},
		"lock を残す入口":     {ciModeHold, "admin", "identity", false},
		"workload root":  {ciModePlan, "admin", "workload", false},
		"管理アカウントでない env": {ciModePlan, "dev", "identity", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, permissionsRequired(c.mode, c.env, c.root))
		})
	}
}

func Test_maskDigits(t *testing.T) {
	t.Parallel()

	t.Run("12桁の数字を伏せ、ほかは残す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "a <account> b 12345678901 <account>9", maskDigits("a 123456789012 b 12345678901 1234567890129"))
	})
}

func Test_ciPolicyStep(t *testing.T) {
	t.Parallel()

	t.Run("名前空間が無ければ errUsage", func(t *testing.T) {
		t.Parallel()
		_, err := ciPolicyStep([]string{"-state", "s", "-work", "w", "-policy", "p", "-decl", "d", "-layer", "l"}, testDeps(nil), &bytes.Buffer{})
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_ciRunPolicy(t *testing.T) {
	t.Parallel()

	t.Run("Policy の木・宣言・plan を作業ディレクトリへ写して conftest を起動する", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.all(ciModePlan, "identity"))
		ls := readKnob(t, f.k, "conftest.ls")
		for _, name := range []string{"rego", "decl.json", "layer.json", "p.rego", "admin-identity.json"} {
			assert.Contains(t, ls, name)
		}
		assert.NotContains(t, ls, "plan.json")
	})

	t.Run("root の名前がファイル名の形でなければ、conftest を起動せずに失敗する", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		s := ciState{Root: "../x", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
		err := ciRunPolicy(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-policy", policyDirWith(t, map[string]string{"p.rego": onePolicy}), fileWith(t, "{}"), fileWith(t, "{}"), []string{"plan.p"})
		require.ErrorIs(t, err, errPolicyJSON)
		assert.NoFileExists(t, filepath.Join(k, "conftest.ls"))
	})

	for name, c := range map[string]struct {
		files map[string]string
		ns    string
		out   string
		want  error
		code  int
	}{
		"名前空間の rego が無ければ失敗する":                         {files: map[string]string{"p.rego": onePolicy}, ns: "plan.q", out: "[]", want: errPolicyRules},
		"rego に規則が無ければ失敗する":                            {files: map[string]string{"p.rego": "package plan.p\n"}, ns: "plan.p", out: "[]", want: errPolicyRules},
		"conftest の結果を読めなければ失敗する":                      {files: map[string]string{"p.rego": onePolicy}, ns: "plan.p", out: "x", want: errPolicyJSON},
		"評価の件数が規則の数と違えば評価できなかったとして ErrCount で、終了コード 2": {files: map[string]string{"p.rego": onePolicy}, ns: "plan.p", out: `[{"namespace":"plan.p","successes":2}]`, want: policyresult.ErrCount, code: 2},
		"評価の件数が規則の数より少なければ ErrCount で、終了コード 2":         {files: map[string]string{"p.rego": onePolicy + "\ndeny contains msg if {\n\tfalse\n\tmsg := \"y\"\n}\n"}, ns: "plan.p", out: `[{"namespace":"plan.p","successes":1}]`, want: policyresult.ErrCount, code: 2},
		"名前空間の規則が1つも評価されなければ ErrEmpty で、終了コード 2":       {files: map[string]string{"p.rego": onePolicy}, ns: "plan.p", out: `[]`, want: policyresult.ErrEmpty, code: 2},
		"違反だけなら errCIPolicy で、終了コード 1":                 {files: map[string]string{"p.rego": onePolicy}, ns: "plan.p", out: `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"bad"}]}]`, want: errCIPolicy, code: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tool, _ := fakeFlow(t, map[string]string{stepCIConftest + ".out": c.out})
			s := ciState{Root: "admin-identity", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
			err := ciRunPolicy(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-policy", policyDirWith(t, c.files), fileWith(t, "{}"), fileWith(t, "{}"), []string{c.ns})
			require.ErrorIs(t, err, c.want)
			if c.code != 0 {
				assert.Equal(t, c.code, exitCode(err))
			}
		})
	}

	t.Run("違反の名前空間と評価できなかった名前空間が混ざれば、評価できなかった側を優先して終了コード 2", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{stepCIConftest + ".out": `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"bad"}]}]`})
		s := ciState{Root: "admin-identity", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
		files := map[string]string{"p.rego": onePolicy, "q.rego": strings.Replace(onePolicy, "plan.p", "plan.q", 1)}
		for _, order := range [][]string{{"plan.p", "plan.q"}, {"plan.q", "plan.p"}} {
			err := ciRunPolicy(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-policy", policyDirWith(t, files), fileWith(t, "{}"), fileWith(t, "{}"), order)
			require.ErrorIs(t, err, policyresult.ErrEmpty, order)
			assert.NotErrorIs(t, err, errCIPolicy, order)
			assert.Equal(t, 2, exitCode(err), order)
			assert.Contains(t, err.Error(), "plan.p", order)
			assert.Contains(t, err.Error(), "plan.q", order)
		}
	})

	t.Run("conftest を起動できなければ ErrTool で、終了コード 2", func(t *testing.T) {
		t.Parallel()
		s := ciState{Root: "admin-identity", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
		err := ciRunPolicy(s, deps{tool: tooltest.Missing, stderr: &bytes.Buffer{}, root: t.TempDir()}, &bytes.Buffer{}, "tmp/ci-policy", policyDirWith(t, map[string]string{"p.rego": onePolicy}), fileWith(t, "{}"), fileWith(t, "{}"), []string{"plan.p"})
		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("違反の文と conftest の stderr はログへ出さず全文へ置き、規則の ID と件数だけを出す", func(t *testing.T) {
		t.Parallel()
		tool, _ := fakeFlow(t, map[string]string{
			stepCIConftest + ".out":    `[{"namespace":"plan.p","successes":0,"failures":[{"msg":"[PLAN-P-01] ` + account + ` が書ける"}]}]`,
			stepCIConftest + ".stderr": "warn " + account + "\n",
		})
		s := ciState{Root: "admin-identity", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
		var stdout, stderr bytes.Buffer
		err := ciRunPolicy(s, deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &stdout, "tmp/ci-policy", policyDirWith(t, map[string]string{"p.rego": onePolicy}), fileWith(t, "{}"), fileWith(t, "{}"), []string{"plan.p"})
		require.ErrorIs(t, err, errCIPolicy)
		assert.Contains(t, stdout.String(), "診断: kind=policy; rule=[PLAN-P-01]; namespace=plan.p; count=1\n")
		assert.Contains(t, stdout.String(), "conftest の stderr（1 行）は全文にあります")
		assert.NotContains(t, stdout.String()+stderr.String()+err.Error(), account)
		raw, rerr := os.ReadFile(s.Out)
		require.NoError(t, rerr)
		assert.Contains(t, string(raw), "warn "+account)
		assert.Contains(t, string(raw), "plan.p: [PLAN-P-01] "+account+" が書ける")
	})

	t.Run("conftest の stderr の行数を数え、空白だけなら行数を出さない", func(t *testing.T) {
		t.Parallel()
		for stderrText, want := range map[string]string{"a\nb\nc\n": "conftest の stderr（3 行）は全文にあります", "\t\n": ""} {
			tool, _ := fakeFlow(t, map[string]string{stepCIConftest + ".out": `[{"namespace":"plan.p","successes":1}]`, stepCIConftest + ".stderr": stderrText})
			s := ciState{Root: "admin-identity", Out: fileWith(t, ""), JSON: fileWith(t, "{}")}
			var stdout bytes.Buffer
			require.NoError(t, ciRunPolicy(s, deps{tool: tool, stderr: &bytes.Buffer{}, root: t.TempDir()}, &stdout, "tmp/ci-policy", policyDirWith(t, map[string]string{"p.rego": onePolicy}), fileWith(t, "{}"), fileWith(t, "{}"), []string{"plan.p"}))
			if want == "" {
				assert.NotContains(t, stdout.String(), "conftest の stderr")
			} else {
				assert.Contains(t, stdout.String(), want)
			}
		}
	})
}

func Test_stringList_String(t *testing.T) {
	t.Parallel()

	t.Run("空白で連ねる", func(t *testing.T) {
		t.Parallel()
		l := stringList{"a", "b"}
		assert.Equal(t, "a b", l.String())
	})
}

func Test_stringList_Set(t *testing.T) {
	t.Parallel()

	t.Run("繰り返し渡した値を順に積む", func(t *testing.T) {
		t.Parallel()
		var l stringList
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.Var(&l, "n", "")
		require.NoError(t, fs.Parse([]string{"-n", "a", "-n", "b"}))
		assert.Equal(t, stringList{"a", "b"}, l)
	})
}

func Test_ciApplyStep(t *testing.T) {
	t.Parallel()

	t.Run("立ち上げを閉じる順序の段を通ったメンバーの apply の入口は、その plan を apply して終わる", func(t *testing.T) {
		t.Parallel()
		f := memberFlow(t, "log-archive", "identity")
		require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "log-archive", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		require.NoError(t, f.step("ci-policy", "-state", f.state, "-work", "tmp/ci-policy", "-policy", f.policy, "-decl", fileWith(t, "{}"), "-layer", fileWith(t, "{}"), "-namespace", "plan.p"))
		require.NoError(t, f.step("ci-bootstrap-close", "-state", f.state))
		require.NoError(t, f.step("ci-apply", "-state", f.state, "-timeout", "5s"))
		require.NoError(t, f.step("ci-upload", "-state", f.state))
		require.NoError(t, f.step("ci-finish", "-state", f.state))
		assert.Contains(t, f.calls(), stepCIApply)
	})

	t.Run("メンバーの apply の入口で立ち上げを閉じる順序の段が走らなければ、apply せず finish がその段で落とす", func(t *testing.T) {
		t.Parallel()
		f := memberFlow(t, "log-archive", "identity")
		require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "log-archive", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		require.NoError(t, f.step("ci-policy", "-state", f.state, "-work", "tmp/ci-policy", "-policy", f.policy, "-decl", fileWith(t, "{}"), "-layer", fileWith(t, "{}"), "-namespace", "plan.p"))
		require.NoError(t, f.step("ci-apply", "-state", f.state, "-timeout", "5s"))
		_ = f.step("ci-upload", "-state", f.state)
		err := f.step("ci-finish", "-state", f.state)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "失敗の段: "+stageClose)
		assert.NotContains(t, f.calls(), stepCIApply)
	})

	t.Run("立ち上げを閉じる順序の段を要る入口は、その段が終わっていなければ apply しない", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		dir := t.TempDir()
		s := ciState{Mode: ciModeApply, Root: "sandbox-identity", Dir: dir, Out: filepath.Join(dir, "out.txt"), Close: true,
			Done: []string{stagePrepare, stageInit, stagePlan, stagePolicy}}
		statePath := filepath.Join(dir, "state.json")
		require.NoError(t, s.save(statePath))
		got, err := ciApplyStep([]string{"-state", statePath, "-timeout", "5s"}, deps{tool: tool, stderr: &bytes.Buffer{}, root: dir}, &bytes.Buffer{})
		require.NoError(t, err)
		assert.Equal(t, "前の段が終わっていないので apply しません", got)
		assert.Empty(t, readKnob(t, k, "calls.log"))
		after, err := loadCIState(statePath)
		require.NoError(t, err)
		assert.Equal(t, s, after)
	})

	t.Run("limit を過ぎれば SIGINT で打ち切り、timeout で落ちる", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{"apply.sleep": ""})
		require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		require.NoError(t, f.step("ci-policy", "-state", f.state, "-work", "tmp/ci-policy", "-policy", f.policy, "-decl", fileWith(t, "{}"), "-layer", fileWith(t, "{}"), "-namespace", "plan.p"))
		require.NoError(t, f.step("ci-bootstrap-close", "-state", f.state))
		// 負荷で sh が trap を張る前に割り込みが届かないよう、打ち切りは起動の遅れより十分に長くする。
		require.ErrorIs(t, f.step("ci-apply", "-state", f.state, "-timeout", "2s"), errApplyTimeout)
		require.NoError(t, f.step("ci-upload", "-state", f.state))
		require.Error(t, f.step("ci-finish", "-state", f.state))
		assert.Equal(t, "failure=timeout\n", readKnob(t, filepath.Dir(f.output), "output"))
		assert.Contains(t, readKnob(t, f.k, "body.txt"), "interrupted")
	})

	t.Run("VPC BPA の create が default-state で落ちれば、診断の後に env の回復の入口を名指す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIApply + ".out": diagLine(t, bpaDiag("us-west-2"), "") + "\n", stepCIApply + ".rc": "1"})
		require.NoError(t, f.step("ci-prepare", "-mode", ciModeApply, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.NoError(t, f.step("ci-init", "-state", f.state))
		require.NoError(t, f.step("ci-plan", "-state", f.state))
		require.NoError(t, f.step("ci-policy", "-state", f.state, "-work", "tmp/ci-policy", "-policy", f.policy, "-decl", fileWith(t, "{}"), "-layer", fileWith(t, "{}"), "-namespace", "plan.p"))
		require.NoError(t, f.step("ci-bootstrap-close", "-state", f.state))
		require.ErrorIs(t, f.step("ci-apply", "-state", f.state, "-timeout", "5s"), errApplyFailed)
		out := f.stdout.String()
		assert.Contains(t, out, "診断: kind=bpa-default-state; region=us-west-2; address=")
		assert.Contains(t, out, "make local-bpa-reimport-admin REGIONS=us-west-2 で")
		s, err := loadCIState(f.state)
		require.NoError(t, err)
		assert.Contains(t, s.Diag[len(s.Diag)-1], "make local-bpa-reimport-admin REGIONS=us-west-2 で")
	})

	t.Run("plan の入口の state は apply しない", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, nil)
		require.NoError(t, f.step("ci-prepare", "-mode", ciModePlan, "-project", "tabp", "-env", "admin", "-root", "identity",
			"-profile", "p", "-base", f.base, "-header", f.header, "-state", f.state))
		require.ErrorIs(t, f.step("ci-apply", "-state", f.state, "-timeout", "1s"), errUsage)
	})

	t.Run("既定の打ち切りは、apply の job の timeout より、後の段を走らせる分だけ短い", func(t *testing.T) {
		t.Parallel()
		assert.LessOrEqual(t, applyTimeout+5*time.Minute, applyJobTimeout)
	})

	t.Run("正でない timeout は errUsage", func(t *testing.T) {
		t.Parallel()
		_, err := ciApplyStep([]string{"-state", "s", "-timeout", "0s"}, testDeps(nil), &bytes.Buffer{})
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("apply の失敗の診断を、apply が書いた区間からだけ出す", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t, map[string]string{stepCIApply + ".rc": "1", stepCIApply + ".out": `{"@level":"error","@message":"Error: creating IAM Role","type":"diagnostic","diagnostic":{"severity":"error",` +
			`"summary":"creating IAM Role (x): operation error IAM: CreateRole, https response error StatusCode: 403, RequestID: r, ` +
			`api error AccessDenied: User: arn:aws:sts::` + account + `:assumed-role/tabp-admin-ci-apply-identity/gha is not authorized ` +
			`to perform: iam:CreateRole on resource: x because no identity-based policy allows the iam:CreateRole action",` +
			`"detail":"","address":"aws_iam_role.this[\"` + account + `\"]"}}` + "\n"})
		require.Error(t, f.all(ciModeApply, "identity"))
		assert.Equal(t, 1, strings.Count(f.stdout.String(), "診断: kind=iam-deny"), f.stdout.String())
		assert.Contains(t, readKnob(t, filepath.Dir(f.output), "output"), "failure=apply\n")
		f.public()
	})
}

func Test_ciRunApply(t *testing.T) {
	t.Parallel()

	t.Run("起動できなければ失敗する", func(t *testing.T) {
		t.Parallel()
		tool := func(ctx context.Context, _ string, _ []string, _ string, _ ...string) *exec.Cmd {
			return exec.CommandContext(ctx, filepath.Join(t.TempDir(), "none"))
		}
		_, err := ciRunApply(ciState{Dir: t.TempDir(), Out: fileWith(t, "")}, deps{tool: tool}, time.Second)
		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.Equal(t, 2, exitCode(err))
	})

	shTool := func(script string) toolFunc {
		return func(ctx context.Context, dir string, env []string, _ string, _ ...string) *exec.Cmd {
			c := exec.CommandContext(ctx, "/bin/sh", "-c", script)
			c.Dir, c.Env = dir, env
			return c
		}
	}

	t.Run("割り込みで落ちた apply は applyTimedOut を返す", func(t *testing.T) {
		t.Parallel()
		code, err := ciRunApply(ciState{Dir: t.TempDir(), Out: fileWith(t, "")}, deps{tool: shTool(`trap 'exit 1' INT; while :; do sleep 0.05; done`)}, 50*time.Millisecond)
		require.NoError(t, err)
		assert.Equal(t, applyTimedOut, code)
	})

	t.Run("期限の内に 0 以外で終わった apply は timeout にせず、その終了コードを返す", func(t *testing.T) {
		t.Parallel()
		code, err := ciRunApply(ciState{Dir: t.TempDir(), Out: fileWith(t, "")}, deps{tool: shTool(`exit 1`)}, time.Minute)
		require.NoError(t, err)
		assert.Equal(t, 1, code)
	})
}

func Test_applyCode(t *testing.T) {
	t.Parallel()

	// 実物の終了コードを持つ ExitError。
	exitWith := func(t *testing.T, code string) error {
		t.Helper()
		err := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit "+code).Run()
		require.Error(t, err)
		return err
	}

	t.Run("割り込みを届けても 0 で終わった apply は timeout にせず 0 を返す", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(true, nil)
		require.NoError(t, err)
		assert.Zero(t, code)
	})

	t.Run("割り込みを届けて 0 以外で終わった apply は applyTimedOut", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(true, exitWith(t, "1"))
		require.NoError(t, err)
		assert.Equal(t, applyTimedOut, code)
	})

	// signal で終わった ExitError（ExitCode が -1）。無視できない KILL で作る。
	killed := func(t *testing.T) error {
		t.Helper()
		err := exec.CommandContext(context.Background(), "/bin/sh", "-c", "kill -9 $$").Run()
		require.Error(t, err)
		return err
	}

	t.Run("割り込みを届けて signal で終わった apply も applyTimedOut", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(true, killed(t))
		require.NoError(t, err)
		assert.Equal(t, applyTimedOut, code)
	})

	t.Run("割り込みを届けずに signal で終わった apply は timeout にせず道具の失敗", func(t *testing.T) {
		t.Parallel()
		_, err := applyCode(false, killed(t))
		require.ErrorIs(t, err, toolrun.ErrTool)
	})

	t.Run("割り込みを届けずに 0 で終わった apply は 0 を返す", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(false, nil)
		require.NoError(t, err)
		assert.Zero(t, code)
	})

	t.Run("割り込みを届けずに 0 以外で終わった apply は、その終了コードを返す", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(false, exitWith(t, "3"))
		require.NoError(t, err)
		assert.Equal(t, 3, code)
	})

	t.Run("割り込みを届けずに 124 で終わった apply も、そのまま 124 を返す", func(t *testing.T) {
		t.Parallel()
		code, err := applyCode(false, exitWith(t, "124"))
		require.NoError(t, err)
		assert.Equal(t, 124, code)
	})

	t.Run("終わり方を読めない Wait の失敗は、割り込みを届けていても道具の失敗", func(t *testing.T) {
		t.Parallel()
		for _, interrupted := range []bool{false, true} {
			_, err := applyCode(interrupted, os.ErrClosed)
			require.ErrorIs(t, err, toolrun.ErrTool, interrupted)
		}
	})
}

func Test_ciUploadStep(t *testing.T) {
	t.Parallel()

	t.Run("state を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := ciUploadStep([]string{"-state", filepath.Join(t.TempDir(), "x.json")}, testDeps(nil), &bytes.Buffer{})
		require.ErrorIs(t, err, errCIState)
	})
}

func Test_ciRunUpload(t *testing.T) {
	t.Parallel()

	t.Run("全文が無ければ aws を起動しない", func(t *testing.T) {
		t.Parallel()
		tool, k := fakeFlow(t, nil)
		s := ciState{Out: filepath.Join(t.TempDir(), "none.txt")}
		require.ErrorIs(t, ciRunUpload(&s, deps{tool: tool}, &bytes.Buffer{}), errCIUpload)
		assert.Empty(t, readKnob(t, k, "calls.log"))
	})

	t.Run("aws の stderr は、許可の文法に当たる欄だけをログへ出す", func(t *testing.T) {
		t.Parallel()
		denied := "\naws: [ERROR]: An error occurred (AccessDenied) when calling the PutObject operation: User: arn:aws:sts::" +
			account + ":assumed-role/x is not authorized to perform: s3:PutObject\n"
		tool, _ := fakeFlow(t, map[string]string{stepCIPutObject + ".rc": "254", stepCIPutObject + ".stderr": denied})
		var stderr bytes.Buffer
		s := ciState{Out: fileWith(t, "x"), OutBucket: "b", Key: "k", Account: account, Region: "ap-northeast-1"}
		require.Error(t, ciRunUpload(&s, deps{tool: tool, stderr: &stderr, root: t.TempDir()}, &bytes.Buffer{}))
		assert.Equal(t, "診断: kind=cli; operation=PutObject; code=AccessDenied; action=s3:PutObject\n", stderr.String())
	})
}

func Test_failureKind(t *testing.T) {
	t.Parallel()

	lock := []byte("Error: " + lockError + "\n")
	for name, c := range map[string]struct {
		step string
		code int
		out  []byte
		want string
	}{
		"plan が lock の取得で落ちれば lock":     {stagePlan, 1, lock, "lock"},
		"plan がほかの理由で落ちれば plan":         {stagePlan, 1, []byte("Error: x"), "plan"},
		"終了コード 1 でない plan は全文を見ずに plan": {stagePlan, 2, lock, "plan"},
		"plan の 124 は timeout にしない":     {stagePlan, applyTimedOut, nil, "plan"},
		"apply の 0 は applied":           {stageApply, 0, lock, "applied"},
		"apply の打ち切りは timeout":          {stageApply, applyTimedOut, lock, "timeout"},
		"apply の打ち切りの1つ手前は apply":       {stageApply, applyTimedOut - 1, nil, "apply"},
		"apply の打ち切りの1つ後は apply":        {stageApply, applyTimedOut + 1, nil, "apply"},
		"apply が lock の取得で落ちれば lock":    {stageApply, 1, lock, "lock"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, failureKind(c.step, c.code, c.out))
		})
	}
}

func Test_waitCode(t *testing.T) {
	t.Parallel()

	t.Run("終了コードを返し、シグナルや待てない失敗は ErrTool", func(t *testing.T) {
		t.Parallel()
		code, err := waitCode(nil)
		require.NoError(t, err)
		assert.Zero(t, code)
		code, err = waitCode(exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 3").Run())
		require.NoError(t, err)
		assert.Equal(t, 3, code)
		_, err = waitCode(exec.CommandContext(context.Background(), "/bin/sh", "-c", "kill -9 $$").Run())
		require.ErrorIs(t, err, toolrun.ErrTool)
		_, err = waitCode(errBoom)
		require.ErrorIs(t, err, toolrun.ErrTool)
	})
}

var errBoom = errors.New("boom")

func Test_ciOutputBucketKind(t *testing.T) {
	t.Parallel()

	t.Run("plan の全文と identity root の apply の全文は tfplan、workload root の apply の全文は tfapply", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "tfplan", ciOutputBucketKind(ciModePlan, "workload"))
		assert.Equal(t, "tfplan", ciOutputBucketKind(ciModeApply, "identity"))
		assert.Equal(t, "tfapply", ciOutputBucketKind(ciModeApply, "workload"))
	})

	t.Run("全文を置く種別と root のどの組でも、lib/tfoutput の置く先と同じ Bucket の種類と key の接頭辞になる", func(t *testing.T) {
		t.Parallel()

		keys := map[string]func(root string) (string, error){
			ciModePlan:  func(root string) (string, error) { return planKey("1", "", "2", "3", root) },
			ciModeDrift: func(root string) (string, error) { return planKey("", "admin", "2", "3", root) },
			ciModeApply: func(root string) (string, error) { return applyKey("2", "3", root) },
		}

		for mode, key := range keys {
			for _, root := range []cientry.Root{cientry.RootIdentity, cientry.RootWorkload} {
				want, ok := tfoutput.LocationOf(mode, root)
				require.True(t, ok, mode)
				assert.Equal(t, want.BucketKind, ciOutputBucketKind(mode, string(root)), mode+" "+string(root))

				got, err := key("admin-" + string(root))
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(got, want.Prefix), got)
			}
		}
	})
}

func Test_ciStatePaths(t *testing.T) {
	t.Parallel()

	t.Run("state の名前から全文・plan の JSON・plan のファイルの置き場を決める", func(t *testing.T) {
		t.Parallel()
		out, jsonPath, tfplan := ciStatePaths("/d/admin-identity.json")
		assert.Equal(t, []string{"/d/admin-identity.txt", "/d/admin-identity.plan.json", "/d/admin-identity.tfplan"}, []string{out, jsonPath, tfplan})
	})
}

func Test_ciRequired(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		s    ciState
		want []string
	}{
		"plan の入口は apply の段を要らない":               {ciState{Mode: ciModePlan}, []string{stagePrepare, stageInit, stagePlan, stagePolicy, stageUpload}},
		"apply の入口は apply の段を要る":                {ciState{Mode: ciModeApply}, []string{stagePrepare, stageInit, stagePlan, stagePolicy, stageApply, stageUpload}},
		"権限の段が要る入口は、Policy の後に権限の段を要る":          {ciState{Mode: ciModePlan, Permissions: true}, []string{stagePrepare, stageInit, stagePlan, stagePolicy, stagePermissions, stageUpload}},
		"立ち上げを閉じる順序の段だけが要る入口は、Policy の後にその段を要る": {ciState{Mode: ciModePlan, Close: true}, []string{stagePrepare, stageInit, stagePlan, stagePolicy, stageClose, stageUpload}},
		"立ち上げを閉じる順序の段が要る入口は、権限の段の後にその段を要る":      {ciState{Mode: ciModePlan, Permissions: true, Close: true}, []string{stagePrepare, stageInit, stagePlan, stagePolicy, stagePermissions, stageClose, stageUpload}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, ciRequired(c.s))
		})
	}
}

func Test_ciState_fail(t *testing.T) {
	t.Parallel()

	t.Run("先に残した種類を上書きしない", func(t *testing.T) {
		t.Parallel()
		var s ciState
		s.fail("plan")
		s.fail("upload")
		assert.Equal(t, "plan", s.Stage)
	})
}

func Test_ciState_done(t *testing.T) {
	t.Parallel()

	t.Run("同じ段を重ねない", func(t *testing.T) {
		t.Parallel()
		var s ciState
		s.done("a")
		s.done("a")
		assert.Equal(t, []string{"a"}, s.Done)
	})
}

func Test_ciState_remove(t *testing.T) {
	t.Parallel()

	t.Run("全文・plan の JSON・plan のファイルを消し、空の置き場は無視する", func(t *testing.T) {
		t.Parallel()
		s := ciState{Out: fileWith(t, "a"), TFPlan: fileWith(t, "b")}
		s.remove()
		assert.NoFileExists(t, s.Out)
		assert.NoFileExists(t, s.TFPlan)
	})
}

func Test_ciState_save(t *testing.T) {
	t.Parallel()

	t.Run("所有者だけが読める権限で書き、読み戻せる", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "s.json")
		s := ciState{Mode: ciModePlan, Dir: "d", Out: "o", Stage: "plan"}
		require.NoError(t, s.save(p))
		got, err := loadCIState(p)
		require.NoError(t, err)
		assert.Equal(t, s, got)
		info, err := os.Stat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})
}

func Test_loadCIState(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"JSON でない":  "x",
		"知らない入口":    `{"mode":"x","dir":"d","out":"o"}`,
		"root が無い":  `{"mode":"plan","out":"o"}`,
		"全文の置き場が無い": `{"mode":"plan","dir":"d"}`,
	} {
		t.Run(name+"なら失敗する", func(t *testing.T) {
			t.Parallel()
			_, err := loadCIState(fileWith(t, body))
			require.ErrorIs(t, err, errCIState)
		})
	}
}

func Test_ciStepArgs(t *testing.T) {
	t.Parallel()

	t.Run("-state が無いか余分な引数があれば errUsage", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{nil, {"-state", "s", "x"}, {"-x"}} {
			_, err := ciStepArgs("x", args, testDeps(nil), nil)
			require.ErrorIs(t, err, errUsage)
		}
	})
}

func Test_appendOut(t *testing.T) {
	t.Parallel()

	t.Run("全文が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := appendOut(ciState{Out: filepath.Join(t.TempDir(), "none")})
		require.Error(t, err)
	})
}

func Test_writeFailure(t *testing.T) {
	t.Parallel()

	t.Run("GITHUB_OUTPUT が無ければ何も書かない", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, writeFailure(nil, "plan"))
	})

	t.Run("GITHUB_OUTPUT の failure に追記する", func(t *testing.T) {
		t.Parallel()
		p := fileWith(t, "a=1\n")
		require.NoError(t, writeFailure([]string{"GITHUB_OUTPUT=" + p}, "plan"))
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "a=1\nfailure=plan\n", string(raw))
	})
}

func Test_appendGitHub(t *testing.T) {
	t.Parallel()

	t.Run("書けなければ errCIOutput", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, appendGitHub(t.TempDir(), "x"), errCIOutput)
	})
}

func Test_readInRoot(t *testing.T) {
	t.Parallel()

	t.Run("ファイルを読み、ディレクトリが無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		got, err := readInRoot(fileWith(t, "x"))
		require.NoError(t, err)
		assert.Equal(t, "x", string(got))
		_, err = readInRoot(filepath.Join(t.TempDir(), "none", "f"))
		require.Error(t, err)
	})
}

func Test_openInRoot(t *testing.T) {
	t.Parallel()

	t.Run("所有者だけが読める権限で作る", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "f")
		f, err := openInRoot(p, os.O_WRONLY|os.O_CREATE)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		info, err := os.Stat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})
}

func Test_writeInRoot(t *testing.T) {
	t.Parallel()

	t.Run("中身を置き換える", func(t *testing.T) {
		t.Parallel()
		p := fileWith(t, "old-old")
		require.NoError(t, writeInRoot(p, []byte("new")))
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "new", string(raw))
	})
}

func Test_copyFile(t *testing.T) {
	t.Parallel()

	t.Run("写し、元が無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		dst := filepath.Join(t.TempDir(), "d")
		require.NoError(t, copyFile(fileWith(t, "x"), dst))
		raw, err := os.ReadFile(dst)
		require.NoError(t, err)
		assert.Equal(t, "x", string(raw))
		require.Error(t, copyFile(filepath.Join(t.TempDir(), "none"), dst))
	})
}

func Test_copyTree(t *testing.T) {
	t.Parallel()

	t.Run("下の階層ごと写す", func(t *testing.T) {
		t.Parallel()
		src := policyDirWith(t, map[string]string{"a.rego": "a", "lib/b.rego": "b"})
		dst := filepath.Join(t.TempDir(), "rego")
		require.NoError(t, copyTree(src, dst))
		assert.FileExists(t, filepath.Join(dst, "lib", "b.rego"))
		require.Error(t, copyTree(filepath.Join(t.TempDir(), "none"), dst))
	})
}

func Test_isVerdict(t *testing.T) {
	t.Parallel()

	t.Run("判定の失敗は真、成り立たない失敗と nil は偽", func(t *testing.T) {
		t.Parallel()
		assert.True(t, isVerdict(xerrors.Wrap(errPlanFailed, "x")))
		assert.True(t, isVerdict(policyresult.ErrViolation))
		assert.False(t, isVerdict(toolrun.ErrTool))
		assert.False(t, isVerdict(errCIInit))
		assert.False(t, isVerdict(nil))
	})
}

func summaryLine(add, chg int) string {
	return `{"@level":"info","type":"change_summary","changes":{"add":` + strconv.Itoa(add) + `,"change":` + strconv.Itoa(chg) +
		`,"import":0,"remove":0,"operation":"plan"}}` + "\n"
}

func Test_managementContexts(t *testing.T) {
	t.Parallel()

	sandbox := branchdecl.Branches{
		Deploy:     []branchdecl.DeployBranch{{Branch: "admin", Env: "admin", From: []string{"release/"}}},
		Lines:      branchdecl.Lines{Release: "release/", Hotfix: "hotfix/"},
		Validation: &branchdecl.Validation{Env: "sandbox"},
	}
	sandboxTargets := []bootstrapclose.Target{{From: "module.state_backend_sandbox", Env: "sandbox", Usecase: "state-backend"}}
	ruleset := func(name string, contexts ...string) string {
		checks := make([]string, 0, len(contexts))
		for _, c := range contexts {
			checks = append(checks, `{"context": "`+c+`"}`)
		}
		return `{"name": "` + name + `", "rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [` + strings.Join(checks, ",") + `]}}]}`
	}
	write := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, requiredchecks.Dir), 0o700))
		for name, body := range files {
			require.NoError(t, os.WriteFile(filepath.Join(root, requiredchecks.Dir, name), []byte(body), 0o600))
		}
		return root
	}

	t.Run("管理アカウントのデプロイブランチの ruleset の context だけを返す", func(t *testing.T) {
		t.Parallel()
		root := write(t, map[string]string{
			"deploy-admin.json":    ruleset("deploy-admin", "deploy-source-check", "sandbox-apply"),
			"deploy-security.json": ruleset("deploy-security", "other"),
		})
		got, err := managementContexts(root, closeDecl, sandboxTargets, sandbox)
		require.NoError(t, err)
		assert.Equal(t, []string{"deploy-source-check", "sandbox-apply"}, got)
	})

	t.Run("検証の器の env を手放す Target が無ければ読まない", func(t *testing.T) {
		t.Parallel()
		got, err := managementContexts(filepath.Join(t.TempDir(), "absent"), closeDecl, []bootstrapclose.Target{{Env: "log-archive"}}, sandbox)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("validation の宣言が無ければ読まない", func(t *testing.T) {
		t.Parallel()
		b := sandbox
		b.Validation = nil
		got, err := managementContexts(filepath.Join(t.TempDir(), "absent"), closeDecl, sandboxTargets, b)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("管理アカウントの env のデプロイブランチが無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		b := sandbox
		b.Deploy = nil
		_, err := managementContexts(write(t, nil), closeDecl, sandboxTargets, b)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "admin のデプロイブランチがありません")
	})

	t.Run("ruleset の置き場に宣言が1つも無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := managementContexts(write(t, nil), closeDecl, sandboxTargets, sandbox)
		require.ErrorIs(t, err, requiredchecks.ErrNone)
	})

	t.Run("管理アカウントのデプロイブランチの ruleset が無ければ空を返す（後段が数えられないとして落とす）", func(t *testing.T) {
		t.Parallel()
		got, err := managementContexts(write(t, map[string]string{"deploy-security.json": ruleset("deploy-security", "sandbox-apply")}), closeDecl, sandboxTargets, sandbox)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("ruleset の宣言を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := managementContexts(write(t, map[string]string{"deploy-admin.json": "{"}), closeDecl, sandboxTargets, sandbox)
		require.ErrorIs(t, err, requiredchecks.ErrRead)
	})
}

func Test_readCloseDecl(t *testing.T) {
	t.Parallel()

	t.Run("root の宣言を読む", func(t *testing.T) {
		t.Parallel()
		got, err := readCloseDecl(closeRepo(t, ""))
		require.NoError(t, err)
		assert.Equal(t, "admin", got.ManagementEnv)
	})

	t.Run("リポジトリ直下が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := readCloseDecl(filepath.Join(t.TempDir(), "absent"))
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})

	t.Run("root の宣言が無ければ読めない", func(t *testing.T) {
		t.Parallel()
		_, err := readCloseDecl(t.TempDir())
		require.ErrorIs(t, err, bootstrapclose.ErrInput)
	})
}
