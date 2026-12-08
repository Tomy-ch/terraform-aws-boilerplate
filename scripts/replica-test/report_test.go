package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reportArgs(out string) []string {
	return []string{"leftovers-report", "-decl", "decl.json", "-region", region, "-out", out, "-resident", residentName}
}

// sandboxCallerResponses は、呼び出し元が sandbox（account alias が `tabp-sandbox-111111111111`）である応答。
func sandboxCallerResponses(r map[string]replicatest.Result) map[string]replicatest.Result {
	r["sts get-caller-identity"] = replicatest.Result{Out: `{"Account":"111111111111","Arn":"arn:aws:sts::111111111111:assumed-role/owner/x","UserId":"AROA:x"}`}
	r["iam list-account-aliases"] = replicatest.Result{Out: `{"AccountAliases":["tabp-sandbox-111111111111"]}`}

	return r
}

// reportHarness は、ファイルの操作を実物の一時ディレクトリで行い、呼び出し元が sandbox である harness。
func reportHarness(t *testing.T, responses map[string]replicatest.Result) (*harness, string) {
	t.Helper()

	if responses == nil {
		responses = map[string]replicatest.Result{}
	}

	h := newHarness(t, sandboxCallerResponses(responses))
	h.d.readFile = func(path string) ([]byte, error) {
		if path == "decl.json" {
			return []byte(declJSON), nil
		}

		return os.ReadFile(path)
	}
	h.d.writeFile, h.d.mkdirAll, h.d.lstat, h.d.remove = os.WriteFile, os.MkdirAll, os.Lstat, os.Remove
	h.d.getenv = func(k string) string {
		if k == "AWS_PROFILE" {
			return "owner"
		}

		return ""
	}

	return h, filepath.Join(t.TempDir(), "report")
}

func Test_job_leftoversReport(t *testing.T) {
	t.Parallel()

	noDelete := func(t *testing.T, responses map[string]replicatest.Result) (*harness, string) {
		t.Helper()

		h, dir := reportHarness(t, responses)
		h.d.readFile = func(path string) ([]byte, error) {
			if path == "decl.json" {
				return []byte(noDeleteJSON), nil
			}

			return os.ReadFile(path)
		}

		return h, dir
	}

	t.Run("空の一覧を受ける種類の空は「残っていない」と数えず、報告を書いた後に 2", func(t *testing.T) {
		t.Parallel()

		h, dir := noDelete(t, noDeleteEmpty(t))

		var out bytes.Buffer

		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d), out.String())
		assert.Equal(t, 5, strings.Count(out.String(), "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n"))
		assert.Contains(t, out.String(), "⚠️ 空の列挙は、残っていないことを示さない。検証の run の residue の結果を見る\n"+errUnproven.Error()+"\n")

		_, err := os.Stat(filepath.Join(dir, reportFile))
		require.NoError(t, err)
	})

	t.Run("空の一覧を受ける種類の1つだけが空でも、その種類の行を出し、見つけた余剰を報告に書いて errUnproven", func(t *testing.T) {
		t.Parallel()

		r := noDeleteEmpty(t)
		r["logs describe-delivery-sources"] = names(t, "deliverySources", "name", noDeletePast+"-sandbox-audit-access-log")
		r["logs describe-delivery-destinations"] = names(t, "deliveryDestinations", "name", noDeletePast+"-sandbox-audit-access-log")
		r["cloudwatch describe-alarms"] = names(t, "MetricAlarms", "AlarmName", noDeletePast+"-sandbox-audit-cfg-x")
		r["cloudtrail describe-trails"] = names(t, "trailList", "Name", noDeletePast+"-sandbox-audit-it")
		h, dir := noDelete(t, r)

		var out bytes.Buffer

		_, err := run(reportArgs(dir), &out, h.d)
		require.ErrorIs(t, err, errUnproven)
		assert.Equal(t, 2, strings.Count(out.String(), "⚠️"))
		assert.Contains(t, out.String(), "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=log-group; count=0\n")

		raw, err := os.ReadFile(filepath.Join(dir, reportFile))
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Contains(t, got.Undeletable, held{Resource: "cloudtrail-trail", ID: noDeletePast + "-sandbox-audit-it", Reason: heldNoDelete})
	})

	t.Run("空の一覧を受ける種類がどれも資源を持てば、空の行を出さず、消さない余剰で 1", func(t *testing.T) {
		t.Parallel()

		r := noDeleteEmpty(t)
		r["logs describe-log-groups"] = names(t, "logGroups", "logGroupName", noDeletePast+"-sandbox-audit-access-log")
		r["logs describe-delivery-sources"] = names(t, "deliverySources", "name", noDeletePast+"-sandbox-audit-access-log")
		r["logs describe-delivery-destinations"] = names(t, "deliveryDestinations", "name", noDeletePast+"-sandbox-audit-access-log")
		r["cloudwatch describe-alarms"] = names(t, "MetricAlarms", "AlarmName", noDeletePast+"-sandbox-audit-cfg-x")
		r["cloudtrail describe-trails"] = names(t, "trailList", "Name", noDeletePast+"-sandbox-audit-it")
		h, dir := noDelete(t, r)

		var out bytes.Buffer

		assert.Equal(t, 1, execute(reportArgs(dir), &out, h.d), out.String())
		assert.NotContains(t, out.String(), "⚠️")
		assert.NotContains(t, out.String(), "residue の結果を見る")
		assert.Contains(t, out.String(), "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=metric-alarm; count=1\n")
	})

	t.Run("消してよい余剰と消さない余剰の識別子と理由を 0700 の置き場の 0600 の報告へ書き、端末には件数と path だけを出し、消さない余剰があれば1", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", pastRun+"-sandbox-ci-plan", "itsb-hand-made")
		h, dir := reportHarness(t, r)

		var out bytes.Buffer
		code := execute(reportArgs(dir), &out, h.d)
		assert.Equal(t, 1, code, out.String())

		path := filepath.Join(dir, reportFile)
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		dinfo, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dinfo.Mode().Perm())

		raw, err := os.ReadFile(path)
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, got.Leftovers.IDs("iam-role"))
		assert.Equal(t, []string{otherKey}, got.Leftovers.IDs("kms-key"))
		assert.Contains(t, got.Undeletable, held{Resource: "iam-role", ID: "itsb-hand-made", Reason: heldNameForm})

		text := out.String()
		assert.Contains(t, text, "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=iam-role; count=1\n")
		assert.Contains(t, text, "報告: "+path+"\n")

		public := strings.Replace(text, "報告: "+path+"\n", "", 1)
		for _, s := range []string{"itsb", "111111111111", otherKey, ownKey, "alias/"} {
			assert.NotContains(t, public, s)
		}

		assert.Equal(t, "", options{mode: "leftovers-report"}.step(), "結果を置かない")
	})

	t.Run("余剰が無ければ空の報告を書き、通る", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, destroyed(t))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())

		raw, err := os.ReadFile(filepath.Join(dir, reportFile))
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Equal(t, 0, got.Leftovers.Count())
		assert.NotNil(t, got.Undeletable)
		assert.Empty(t, got.Undeletable)
	})

	t.Run("AWS_PROFILE が無ければ2で、aws を起動せず報告を書かない", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, stranded(t))
		h.d.getenv = func(string) string { return "" }

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.Empty(t, h.aws.Calls)
		assert.NoDirExists(t, dir)
		assert.Contains(t, out.String(), "AWS_PROFILE が無い")
	})

	t.Run("列挙の失敗では報告を書かない", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["kms list-keys"] = replicatest.Result{Err: replica.ErrAWS}
		h, dir := reportHarness(t, r)

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.NoFileExists(t, filepath.Join(dir, reportFile))
	})

	t.Run("置き場が所有者のほかに開いていれば書かない", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, stranded(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o755))

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.NoFileExists(t, filepath.Join(dir, reportFile))
	})

	t.Run("前の報告の権限が広くても 0600 で書き直す", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, destroyed(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, reportFile), []byte("old"), 0o644))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())

		info, err := os.Stat(filepath.Join(dir, reportFile))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("-out の directory の名前が、公開できない形に当たっても、報告の path の行を出す（端末の行は検査に通さない）", func(t *testing.T) {
		t.Parallel()

		h, _ := reportHarness(t, destroyed(t))
		dir := filepath.Join(t.TempDir(), "vpc-deadbeef")
		require.True(t, replica.Unpublishable(dir, ""))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())
		assert.Contains(t, out.String(), "報告: "+filepath.Join(dir, reportFile)+"\n")
		assert.NotContains(t, out.String(), replica.Withheld)
		assert.FileExists(t, filepath.Join(dir, reportFile))
	})

	t.Run("入口は -out と -resident を要り、-work を受けない", func(t *testing.T) {
		t.Parallel()

		_, err := parseArgs([]string{"leftovers-report", "-decl", "decl.json", "-region", region, "-work", work, "-resident", residentName}, func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
		_, err = parseArgs(reportArgs("relative/dir"), func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
		_, err = parseArgs([]string{"leftovers-report", "-decl", "decl.json", "-region", region, "-out", "/abs"}, func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
	})

	invalidate := map[string]func(r map[string]replicatest.Result, h *harness){
		"列挙が失敗した": func(r map[string]replicatest.Result, _ *harness) {
			r["kms list-keys"] = replicatest.Result{Err: replica.ErrAWS}
		},
		"呼び出し元が sandbox でない": func(r map[string]replicatest.Result, _ *harness) {
			r["iam list-account-aliases"] = replicatest.Result{Out: `{"AccountAliases":["tabp-prd-111111111111"]}`}
		},
		"報告を書けない": func(_ map[string]replicatest.Result, h *harness) {
			h.d.writeFile = func(string, []byte, os.FileMode) error { return os.ErrPermission }
		},
	}

	for name, setup := range invalidate {
		t.Run(name+"起動は2で、前の報告を残さない", func(t *testing.T) {
			t.Parallel()

			r := sandboxCallerResponses(stranded(t))
			h, dir := reportHarness(t, r)
			setup(r, h)
			require.NoError(t, os.MkdirAll(dir, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, reportFile), []byte("old"), 0o600))

			var out bytes.Buffer
			assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d), out.String())
			assert.NoFileExists(t, filepath.Join(dir, reportFile))
			assertPublic(t, out.String())
		})
	}

	t.Run("前の報告を消せなければ2で、aws を起動しない", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では書き込みを外したディレクトリのファイルも消せるため検証できない")

		h, dir := reportHarness(t, stranded(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, reportFile), []byte("old"), 0o600))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.Empty(t, h.aws.Calls)
		assert.Contains(t, out.String(), "前の報告を消せません")
	})

	t.Run("報告の path が symlink なら、link を新しい報告に置き換え、link の先を書き換えない", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, destroyed(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))

		target := filepath.Join(t.TempDir(), "target")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, reportFile)))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())

		info, err := os.Lstat(filepath.Join(dir, reportFile))
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())

		raw, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(raw))
	})
}

func Test_job_sandboxCaller(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, caller, aliases replicatest.Result) (*replicatest.FakeAWS, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{"sts get-caller-identity": caller, "iam list-account-aliases": aliases})

		return h.aws, (&job{o: options{resident: residentName}, d: h.d}).sandboxCaller()
	}

	identity := replicatest.Result{Out: `{"Account":"111111111111"}`}

	t.Run("alias が <-resident>-sandbox-<呼び出し元のアカウント> の1つだけなら通る", func(t *testing.T) {
		t.Parallel()

		fa, err := check(t, identity, replicatest.Result{Out: `{"AccountAliases":["tabp-sandbox-111111111111"]}`})
		require.NoError(t, err)
		assert.Equal(t, []string{"sts get-caller-identity --output json", "iam list-account-aliases --output json"}, fa.Calls)
	})

	for name, aliases := range map[string]string{
		"alias が無い":           `{"AccountAliases":[]}`,
		"alias が2つ":           `{"AccountAliases":["tabp-sandbox-111111111111","x"]}`,
		"別のアカウントの ID の alias": `{"AccountAliases":["tabp-sandbox-222222222222"]}`,
		"別の env の alias":      `{"AccountAliases":["tabp-prd-111111111111"]}`,
		"別の project の alias":  `{"AccountAliases":["other-sandbox-111111111111"]}`,
		"接尾辞の付いた alias":       `{"AccountAliases":["tabp-sandbox-111111111111-x"]}`,
	} {
		t.Run(name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err := check(t, identity, replicatest.Result{Out: aliases})
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}

	for name, c := range map[string][2]replicatest.Result{
		"Account が無い":         {{Out: `{}`}, {Out: `{"AccountAliases":["tabp-sandbox-111111111111"]}`}},
		"Account が12桁でない":     {{Out: `{"Account":"11111111111"}`}, {Out: `{"AccountAliases":["tabp-sandbox-11111111111"]}`}},
		"AccountAliases が無い":  {identity, {Out: `{}`}},
		"alias の応答が JSON でない": {identity, {Out: `x`}},
	} {
		t.Run(name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := check(t, c[0], c[1])
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("要求の失敗を返し、alias を読まない", func(t *testing.T) {
		t.Parallel()

		fa, err := check(t, replicatest.Result{Err: replica.ErrAWS}, replicatest.Result{})
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Len(t, fa.Calls, 1)
	})
}

func Test_job_privateDir(t *testing.T) {
	t.Parallel()

	privateDir := func(t *testing.T, setup func(dir string)) error {
		t.Helper()

		h, dir := reportHarness(t, nil)
		setup(dir)

		return (&job{d: h.d}).privateDir(dir)
	}

	t.Run("無ければ 0700 で作って通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, privateDir(t, func(string) {}))
	})

	for name, setup := range map[string]func(dir string){
		"グループに読める（0750）": func(dir string) {
			_ = os.MkdirAll(dir, 0o700)
			_ = os.Chmod(dir, 0o750)
		},
		"ほかの人に入れる（0701）": func(dir string) {
			_ = os.MkdirAll(dir, 0o700)
			_ = os.Chmod(dir, 0o701)
		},
		"ディレクトリへの symlink": func(dir string) {
			target := dir + "-target"
			_ = os.MkdirAll(target, 0o700)
			_ = os.Symlink(target, dir)
		},
		"ファイル": func(dir string) {
			_ = os.WriteFile(dir, nil, 0o600)
		},
	} {
		t.Run(name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, privateDir(t, setup), replica.ErrPrecondition)
		})
	}

	t.Run("作れなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, nil)
		h.d.mkdirAll = func(string, os.FileMode) error { return os.ErrPermission }
		require.ErrorIs(t, (&job{d: h.d}).privateDir(dir), replica.ErrPrecondition)
	})
}
