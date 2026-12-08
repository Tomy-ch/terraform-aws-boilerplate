package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	replicaDataDir = work + "/replica"
	bwDataDir      = work + "/backend-write"
	statePathFlag  = "-state=" + work + "/replica.tfstate"
	bucketAddress  = "module.state_backend.module.s3.aws_s3_bucket.this"
)

var tfVarFlags = []string{
	"-var=project=" + thisRun, "-var=integration_role_arn=" + roleARN, "-var=permissions_boundary_arn=" + boundaryARN,
}

func tfOpts(mode string) options {
	return options{mode: mode, decl: "decl.json", region: region, run: thisRun, work: work, fixture: fixture, lock: lockPath, roleARN: roleARN}
}

func withVars(args ...string) []string {
	return append(args, tfVarFlags...)
}

func notEmptyDiag() replica.TFDiagnostic {
	return replica.TFDiagnostic{
		Severity: "error", Summary: "deleting S3 Bucket (" + stateBucket + "): " + sdkError("S3", "DeleteBucket", 409, "BucketNotEmpty"),
		Address: bucketAddress,
	}
}

func Test_job_tf(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, stream bool, step replicatest.TFStep) (string, []byte, error) {
		t.Helper()

		h := newHarness(t, nil, step)

		var out bytes.Buffer

		got, err := h.job(t, tfOpts("apply"), &out).tf(fixture, stream, step.Args...)

		return out.String(), got, err
	}

	t.Run("0 の終了は stdout を返し、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, got, err := call(t, false, replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"output", "-json"}, Out: "{}"})
		require.NoError(t, err)
		assert.Equal(t, "{}", string(got))
		assert.Empty(t, out)
	})

	t.Run("stream の失敗は diagnostic と終了コードの行を出して replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, true, replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"apply"}, Out: diagLine(t, "Error acquiring the state lock", "", ""), Code: 1})
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, err.Error(), "terraform apply")
		assert.Equal(t, "診断: kind=unparsed; summary=Error acquiring the state lock\n診断: kind=core; exit=1\n", out)
		assertPublic(t, out)
	})

	t.Run("stream でない失敗は stdout を読まず、終了コードの行だけを出す", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, false, replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init"}, Out: diagLine(t, "Error acquiring the state lock", "", ""), Code: 1})
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Equal(t, "診断: kind=core; exit=1\n", out)
	})

	t.Run("起動できなければその error を返し、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, false, replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init"}, Err: replica.ErrTerraform})
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Empty(t, out)
	})
}

func Test_job_tfVars(t *testing.T) {
	t.Parallel()

	vars := func(t *testing.T, fixtureVars string) []string {
		t.Helper()

		j := newHarness(t, nil).job(t, tfOpts("apply"), &bytes.Buffer{})
		j.decl = declWith(t, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, `"fixture_vars":`+fixtureVars)

		return j.tfVars()
	}

	t.Run("宣言の fixture_vars が2つなら、project と検証の role と、その名前の boundary を渡す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, tfVarFlags, newHarness(t, nil).job(t, tfOpts("apply"), &bytes.Buffer{}).tfVars())
	})

	t.Run("宣言の fixture_vars が空なら、project だけを渡す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"-var=project=" + thisRun}, vars(t, `[]`))
	})

	for name, c := range map[string]struct {
		fixtureVars string
		want        []string
	}{
		"検証の role だけ": {`["integration_role_arn"]`, []string{"-var=project=" + thisRun, "-var=integration_role_arn=" + roleARN}},
		"boundary だけ": {`["permissions_boundary_arn"]`, []string{"-var=project=" + thisRun, "-var=permissions_boundary_arn=" + boundaryARN}},
	} {
		t.Run("宣言の fixture_vars が"+name+"なら、project とその1つを渡す", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, vars(t, c.fixtureVars))
		})
	}

	t.Run("宣言の fixture_vars の順が逆でも、渡す順は変わらない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, tfVarFlags, vars(t, `["permissions_boundary_arn","integration_role_arn"]`))
	})
}

func Test_job_statePath(t *testing.T) {
	t.Parallel()

	t.Run("作業ディレクトリの中", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, work+"/replica.tfstate", newHarness(t, nil).job(t, tfOpts("apply"), &bytes.Buffer{}).statePath())
	})
}

func applySteps(t *testing.T) []replicatest.TFStep {
	t.Helper()

	return []replicatest.TFStep{
		{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}},
		{Dir: fixture, DataDir: replicaDataDir, Args: withVars("apply", "-auto-approve", "-input=false", "-json", statePathFlag)},
		{Dir: fixture, DataDir: replicaDataDir, Args: []string{"output", "-json", statePathFlag}, Out: outputsJSON(t)},
	}
}

func Test_job_apply(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, steps ...replicatest.TFStep) *harness {
		t.Helper()

		h := newHarness(t, nil, steps...)
		h.fs.Files[lockPath] = []byte("lock")

		return h
	}

	recordPath := filepath.Join(work, "record.json")

	t.Run("lock を写し、init・apply・output の後に記録を書く", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)

		var out bytes.Buffer

		require.NoError(t, h.job(t, tfOpts("apply"), &out).apply())
		assert.Equal(t, "lock", string(h.fs.Files[fixture+"/.terraform.lock.hcl"]))
		assert.Equal(t, []string{work}, h.fs.Dirs)
		assert.JSONEq(t, toJSON(t, testRecord()), string(h.fs.Files[recordPath]))
		assert.Equal(t, 0o600, int(h.fs.Perms[recordPath]))
		assert.Equal(t, "✅ fixture を apply し、複製の名前を記録した\n", out.String())
		assert.Empty(t, h.aws.Calls)
	})

	presentResult := filepath.Join(work, replica.ResultsDir, replica.StepPresent)

	t.Run("空の一覧を受ける種類を宣言しない usecase は、正の対照の結果に触れず、その書き込みが失敗する置き場でも記録を書く", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)
		h.fs.Files[presentResult] = []byte("0\n")
		h.fs.FailWrite[presentResult] = true

		var out bytes.Buffer

		require.NoError(t, h.job(t, tfOpts("apply"), &out).apply())
		assert.Equal(t, "0\n", string(h.fs.Files[presentResult]))
		assert.Contains(t, h.fs.Files, recordPath)
	})

	emptyOK := func(t *testing.T, h *harness, out *bytes.Buffer) *job {
		t.Helper()

		o := tfOpts("apply")
		o.run = noDeleteRun

		return &job{o: o, decl: noDeleteDecl(t), d: h.d, r: replica.NewReport(out)}
	}

	t.Run("空の一覧を受ける種類を宣言する usecase は、terraform を起動する前に、前の run の正の対照の結果を 2 で置き直す", func(t *testing.T) {
		t.Parallel()

		h := setup(t, replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}, Code: 1})
		h.fs.Files[presentResult] = []byte("0\n")

		var out bytes.Buffer

		require.ErrorIs(t, emptyOK(t, h, &out).apply(), replica.ErrTerraform)
		assert.Equal(t, "2\n", string(h.fs.Files[presentResult]))
	})

	t.Run("空の一覧を受ける種類を宣言する usecase の apply が通っても、正の対照の結果は 2 のままで、この run の記録を書く", func(t *testing.T) {
		t.Parallel()

		bucket, logs := noDeleteRun+"-sandbox-audit-111111111111-ap-northeast-1-an", noDeleteRun+"-sandbox-audit-access-log"
		alarm, trail := noDeleteRun+"-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", noDeleteRun+"-sandbox-audit-it"

		outputs := map[string]any{}
		for name, value := range map[string]string{
			"region": region, "bucket_name": bucket, "log_group_name": logs, "source_name": logs, "destination_name": logs,
			"alarm_name": alarm, "trail_name": trail,
		} {
			outputs[name] = map[string]any{"sensitive": false, "type": "string", "value": value}
		}

		vars := []string{"-var=project=" + noDeleteRun}
		h := setup(t,
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}},
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: append([]string{"apply", "-auto-approve", "-input=false", "-json", statePathFlag}, vars...)},
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"output", "-json", statePathFlag}, Out: toJSON(t, outputs)},
		)
		h.fs.Files[presentResult] = []byte("0\n")

		var out bytes.Buffer

		require.NoError(t, emptyOK(t, h, &out).apply())
		assert.Equal(t, "2\n", string(h.fs.Files[presentResult]))

		var rec replica.Record
		require.NoError(t, json.Unmarshal(h.fs.Files[recordPath], &rec))
		assert.Equal(t, noDeleteRun, rec.Project)
		assert.Equal(t, []string{alarm}, rec.Resources["metric-alarm"])
		assert.Equal(t, []string{trail}, rec.Resources["cloudtrail-trail"])
	})

	t.Run("空の一覧を受ける種類を宣言する usecase は、正の対照の結果を置き直せなければ、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := setup(t)
		h.fs.FailWrite[presentResult] = true

		var out bytes.Buffer

		require.ErrorIs(t, emptyOK(t, h, &out).apply(), replica.ErrPrecondition)
		assert.Zero(t, h.tf.Used())
	})

	for name, c := range map[string]struct {
		edit func(h *harness)
	}{
		"lock を読めない":    {func(h *harness) { delete(h.fs.Files, lockPath) }},
		"lock を写せない":    {func(h *harness) { h.fs.FailWrite[fixture+"/.terraform.lock.hcl"] = true }},
		"作業ディレクトリを作れない": {func(h *harness) { h.fs.FailMkdir = true }},
	} {
		t.Run(name+"なら terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := setup(t)
			c.edit(h)

			require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), replica.ErrPrecondition)
			assert.NotContains(t, h.fs.Files, recordPath)
		})
	}

	t.Run("init の失敗で止まり、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)[:1]
		steps[0].Code = 1
		h := setup(t, steps...)

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &out).apply(), replica.ErrTerraform)
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
		assert.NotContains(t, h.fs.Files, recordPath)
	})

	t.Run("apply の失敗は diagnostic を出して止まり、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)[:2]
		steps[1].Code = 1
		steps[1].Out = diagLine(t, "creating S3 Bucket ("+stateBucket+"): "+sdkError("S3", "CreateBucket", 403, "AccessDenied"), "", bucketAddress)
		h := setup(t, steps...)

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &out).apply(), replica.ErrTerraform)
		assert.Contains(t, out.String(), "診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=CreateBucket; status=403; code=AccessDenied\n")
		assertPublic(t, out.String())
		assert.NotContains(t, h.fs.Files, recordPath)
	})

	t.Run("output が空なら replica.ErrOutputs で、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)
		steps[2].Out = "{}"
		h := setup(t, steps...)

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), replica.ErrOutputs)
		assert.NotContains(t, h.fs.Files, recordPath)
	})

	t.Run("fixture の region が -region と違えば、記録を書いたうえで replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)
		o := tfOpts("apply")
		o.region = "us-east-1"

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, o, &out).apply(), replica.ErrRecord)
		assert.JSONEq(t, toJSON(t, testRecord()), string(h.fs.Files[recordPath]))
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("記録を書けなければ replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)
		h.fs.FailWrite[recordPath] = true

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), replica.ErrRecord)
	})
}

func Test_job_requireRecord(t *testing.T) {
	t.Parallel()

	t.Run("記録を返す", func(t *testing.T) {
		t.Parallel()

		rec, err := newHarness(t, nil).withRecord(t, testRecord()).job(t, tfOpts("drift"), &bytes.Buffer{}).requireRecord()
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("記録が無ければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := newHarness(t, nil).job(t, tfOpts("drift"), &bytes.Buffer{}).requireRecord()
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("読めない記録は replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[filepath.Join(work, "record.json")] = []byte("x")

		_, err := h.job(t, tfOpts("drift"), &bytes.Buffer{}).requireRecord()
		require.ErrorIs(t, err, replica.ErrRecord)
	})
}

func Test_job_optionalRecord(t *testing.T) {
	t.Parallel()

	opts := options{mode: "present", decl: "decl.json", region: region, run: thisRun, work: work}

	t.Run("-region と同じ region の記録を返す", func(t *testing.T) {
		t.Parallel()

		rec, found, err := newHarness(t, nil).withRecord(t, testRecord()).job(t, opts, &bytes.Buffer{}).optionalRecord()
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("記録が無ければ false で、error にしない", func(t *testing.T) {
		t.Parallel()

		_, found, err := newHarness(t, nil).job(t, opts, &bytes.Buffer{}).optionalRecord()
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("記録の region が -region と違えば replica.ErrRecord", func(t *testing.T) {
		t.Parallel()

		o := opts
		o.region = "us-east-1"

		_, found, err := newHarness(t, nil).withRecord(t, testRecord()).job(t, o, &bytes.Buffer{}).optionalRecord()
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.False(t, found)
	})

	t.Run("-region が無ければ region を比べない", func(t *testing.T) {
		t.Parallel()

		_, found, err := newHarness(t, nil).withRecord(t, testRecord()).job(t, tfOpts("drift"), &bytes.Buffer{}).optionalRecord()
		require.NoError(t, err)
		assert.True(t, found)
	})
}

func Test_job_drift(t *testing.T) {
	t.Parallel()

	plan := func(code int, out string) replicatest.TFStep {
		return replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: withVars("plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag), Code: code, Out: out}
	}

	drift := func(t *testing.T, h *harness) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		j := h.job(t, tfOpts("drift"), &out)
		err := j.drift()

		return out.String(), err, j.r.Result()
	}

	t.Run("差分が無い（0）なら通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := drift(t, newHarness(t, nil, plan(0, "")).withRecord(t, testRecord()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ apply の直後の plan に差分が無い\n診断: kind=core; exit=0\n", out)
	})

	t.Run("差分がある（2）なら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := drift(t, newHarness(t, nil, plan(2, "")).withRecord(t, testRecord()))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ apply の直後の plan に差分がある")
	})

	t.Run("plan の失敗（1）は diagnostic を出して replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		out, err, _ := drift(t, newHarness(t, nil, plan(1, diagLine(t, "Invalid value for variable", "", ""))).withRecord(t, testRecord()))
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Equal(t, "診断: kind=unparsed; summary=Invalid value for variable\n診断: kind=core; exit=1\n", out)
	})

	t.Run("起動できなければその error", func(t *testing.T) {
		t.Parallel()

		step := plan(0, "")
		step.Err = replica.ErrTerraform

		_, err, _ := drift(t, newHarness(t, nil, step).withRecord(t, testRecord()))
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	t.Run("記録が無ければ plan を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err, _ := drift(t, newHarness(t, nil))
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}

func Test_job_destroy(t *testing.T) {
	t.Parallel()

	opts := func(expect string) options {
		o := tfOpts("destroy")
		o.lock, o.expect = "", expect

		return o
	}
	step := func(code int, out string) replicatest.TFStep {
		return replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: withVars("destroy", "-auto-approve", "-input=false", "-json", statePathFlag), Code: code, Out: out}
	}
	withState := func(h *harness) *harness {
		h.fs.Files[work+"/replica.tfstate"] = []byte("{}")

		return h
	}

	t.Run("1回目は BucketNotEmpty だけの失敗を期待どおりにする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		h := withState(newHarness(t, nil, step(1, toJSON(t, map[string]any{"type": "diagnostic", "diagnostic": notEmptyDiag()}))))
		j := h.job(t, opts(expectNotEmpty), &out)
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.Result())
		assert.Contains(t, out.String(), "✅ 1回目の destroy は")
		assertPublic(t, out.String())
	})

	t.Run("2回目は通ることを期待どおりにする", func(t *testing.T) {
		t.Parallel()

		j := withState(newHarness(t, nil, step(0, ""))).job(t, opts(expectClean), &bytes.Buffer{})
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.Result())
	})

	t.Run("JSON でない出力は終了コードの行を出して replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := withState(newHarness(t, nil, step(1, "panic: "+stateBucket))).job(t, opts(expectNotEmpty), &out).destroy()
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("起動できなければその error", func(t *testing.T) {
		t.Parallel()

		s := step(0, "")
		s.Err = replica.ErrTerraform

		require.ErrorIs(t, withState(newHarness(t, nil, s)).job(t, opts(expectClean), &bytes.Buffer{}).destroy(), replica.ErrTerraform)
	})

	t.Run("state が無ければ、2回目は起動せずにそのことを出して通す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		j := newHarness(t, nil).job(t, opts(expectClean), &out)
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.Result())
		assert.Equal(t, "⚠️ fixture の state が無いので destroy を起動しない（作られた資源は residue が照らす）\n", out.String())
	})

	t.Run("state が無ければ、1回目は起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, newHarness(t, nil).job(t, opts(expectNotEmpty), &bytes.Buffer{}).destroy(), replica.ErrPrecondition)
	})

	t.Run("state を読めなければ起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.FailRead[work+"/replica.tfstate"] = true

		require.ErrorIs(t, h.job(t, opts(expectClean), &bytes.Buffer{}).destroy(), replica.ErrPrecondition)
	})
}

func Test_checkDestroy(t *testing.T) {
	t.Parallel()

	other := replica.TFDiagnostic{Severity: "error", Summary: sdkError("S3", "DeleteBucket", 403, "AccessDenied"), Address: bucketAddress}
	unparsed := replica.TFDiagnostic{Severity: "error", Summary: "deleting " + stateBucket}

	check := func(t *testing.T, expect string, code int, diags ...replica.TFDiagnostic) (string, error) {
		t.Helper()

		return runCheck(t, func(r *replica.Report) { checkDestroy(r, expect, code, diags) })
	}

	t.Run("1回目: すべて BucketNotEmpty なら、その数を出して通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1, notEmptyDiag(), notEmptyDiag())
		require.NoError(t, err)
		assert.Equal(t, "✅ 1回目の destroy は、版の残る Bucket の削除の BucketNotEmpty だけで止まった\n診断: kind=api-error; code=BucketNotEmpty; count=2\n", out)
	})

	t.Run("1回目: 通ったら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 0)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ 1回目の destroy が通った")
	})

	t.Run("1回目: 失敗して diagnostic が無ければ NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ destroy が失敗し、error の diagnostic が無い\n診断: kind=core; exit=1")
	})

	t.Run("1回目: BucketNotEmpty のほかの理由が混じれば、その理由を出して NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1, notEmptyDiag(), other)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ 1回目の destroy が、版の残る Bucket の BucketNotEmpty のほかの理由で失敗した\n診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=DeleteBucket; status=403; code=AccessDenied\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("1回目: 読めない理由も NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1, unparsed)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=unparsed")
	})

	t.Run("2回目: 通れば通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectClean, 0)
		require.NoError(t, err)
		assert.Equal(t, "✅ destroy が通った\n診断: kind=core; exit=0\n", out)
	})

	t.Run("2回目: BucketNotEmpty の失敗も NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectClean, 1, notEmptyDiag())
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ destroy が失敗した\n診断: kind=api-error")
		assert.NotContains(t, out, "✅")
	})

	t.Run("2回目: 失敗して diagnostic が無ければ NG", func(t *testing.T) {
		t.Parallel()

		_, err := check(t, expectClean, 1)
		require.ErrorIs(t, err, replica.ErrNG)
	})
}
