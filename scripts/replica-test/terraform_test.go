package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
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

func notEmptyDiag() tfDiagnostic {
	return tfDiagnostic{
		Severity: "error", Summary: "deleting S3 Bucket (" + stateBucket + "): " + sdkError("S3", "DeleteBucket", 409, "BucketNotEmpty"),
		Address: bucketAddress,
	}
}

func Test_hostTerraform(t *testing.T) {
	t.Parallel()

	tool := func(t *testing.T) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "terraform")
		fakeexec.Write(t, path, "#!/bin/sh\n"+
			"echo \"$(pwd -P)|$TF_DATA_DIR|$TF_IN_AUTOMATION|$TF_INPUT|$CHECKPOINT_DISABLE|$*\"\n"+
			"echo 'arn:aws:iam::111111111111:role/x' >&2\n"+
			"if [ \"$1\" = fail ]; then exit 3; fi\n", 0o755)

		return path
	}

	t.Run("dir で、TF_DATA_DIR と自動の実行の env を足して起動し、stdout と0を返す", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		resolved, err := filepath.EvalSymlinks(dir)
		require.NoError(t, err)

		out, code, err := hostTerraform(tool(t))(dir, "/data/replica", "plan", "-json")
		require.NoError(t, err)
		assert.Equal(t, 0, code)
		assert.Equal(t, resolved+"|/data/replica|1|0|1|plan -json\n", string(out))
	})

	t.Run("0 でない終了は終了コードで返し、error にせず、stderr を入れない", func(t *testing.T) {
		t.Parallel()

		out, code, err := hostTerraform(tool(t))(t.TempDir(), "/data", "fail")
		require.NoError(t, err)
		assert.Equal(t, 3, code)
		assert.NotContains(t, string(out), "111111111111")
	})

	t.Run("terraform が無ければ errTerraform", func(t *testing.T) {
		t.Parallel()

		_, _, err := hostTerraform(filepath.Join(t.TempDir(), "absent"))(t.TempDir(), "/data", "plan")
		require.ErrorIs(t, err, errTerraform)
	})

	t.Run("dir が無ければ起動できず errTerraform", func(t *testing.T) {
		t.Parallel()

		_, _, err := hostTerraform(tool(t))(filepath.Join(t.TempDir(), "absent"), "/data", "plan")
		require.ErrorIs(t, err, errTerraform)
	})
}

func Test_tfErrors(t *testing.T) {
	t.Parallel()

	t.Run("error の diagnostic だけを返し、ほかの行と空行を飛ばす", func(t *testing.T) {
		t.Parallel()

		out := strings.Join([]string{
			`{"@level":"info","type":"version","terraform":"1.17.2"}`,
			"",
			`{"@level":"warn","type":"diagnostic","diagnostic":{"severity":"warning","summary":"w"}}`,
			diagLine(t, "s", "d", bucketAddress),
			`{"type":"change_summary","changes":{"add":0}}`,
		}, "\n")

		diags, err := tfErrors([]byte(out))
		require.NoError(t, err)
		assert.Equal(t, []tfDiagnostic{{Severity: "error", Summary: "s", Detail: "d", Address: bucketAddress}}, diags)
	})

	t.Run("空の出力は0件", func(t *testing.T) {
		t.Parallel()

		diags, err := tfErrors(nil)
		require.NoError(t, err)
		assert.Empty(t, diags)
	})

	for name, out := range map[string]string{
		"JSON でない行":             "Error: x",
		"type の無い行":             `{"diagnostic":{"severity":"error"}}`,
		"途中の JSON でない行":         diagLine(t, "s", "", "") + "\npanic: x",
		"読める長さの上限（16MiB）を超える1行": `{"type":"version","pad":"` + strings.Repeat("x", 1<<24) + `"}`,
	} {
		t.Run(name+"は errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := tfErrors([]byte(out))
			require.ErrorIs(t, err, errResponse)
		})
	}
}

func Test_diagFields(t *testing.T) {
	t.Parallel()

	t.Run("summary の AWS の error と address を取り、版の残る Bucket の削除と判じる", func(t *testing.T) {
		t.Parallel()

		fields, notEmpty := diagFields(notEmptyDiag())
		assert.True(t, notEmpty)
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, "診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=DeleteBucket; status=409; code=BucketNotEmpty", line)
		assert.Zero(t, masked)
	})

	t.Run("summary に無ければ detail から取る", func(t *testing.T) {
		t.Parallel()

		fields, notEmpty := diagFields(tfDiagnostic{Summary: "deleting S3 Bucket (" + stateBucket + ")", Detail: sdkError("S3", "DeleteBucket", 409, "BucketNotEmpty")})
		assert.True(t, notEmpty)
		assert.Equal(t, "BucketNotEmpty", field(fields, "code"))
	})

	for name, d := range map[string]tfDiagnostic{
		"別の code":         {Summary: sdkError("S3", "DeleteBucket", 403, "AccessDenied")},
		"別の operation":    {Summary: sdkError("S3", "DeleteObject", 409, "BucketNotEmpty")},
		"別の service":      {Summary: sdkError("KMS", "DeleteBucket", 409, "BucketNotEmpty")},
		"AWS の error でない": {Summary: "Error acquiring the state lock"},
	} {
		t.Run(name+"は版の残る Bucket の削除と判じない", func(t *testing.T) {
			t.Parallel()

			_, notEmpty := diagFields(d)
			assert.False(t, notEmpty)
		})
	}

	t.Run("AWS の error でなければ unparsed と、文法に当たる summary を出す", func(t *testing.T) {
		t.Parallel()

		fields, _ := diagFields(tfDiagnostic{Summary: "Error acquiring the state lock"})
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, "診断: kind=unparsed; summary=Error acquiring the state lock", line)
		assert.Zero(t, masked)
	})

	t.Run("文法に当たらない summary と address の key は伏せる", func(t *testing.T) {
		t.Parallel()

		fields, _ := diagFields(tfDiagnostic{Summary: "creating " + stateBucket, Address: `module.x["` + thisRun + `"].aws_s3_bucket.this`})
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, `診断: kind=unparsed; address=module.x`+publicdiag.MaskedKey+`.aws_s3_bucket.this`, line)
		assert.Equal(t, 1, masked)
	})

	t.Run("address が無ければ欄に入れない", func(t *testing.T) {
		t.Parallel()

		fields, _ := diagFields(tfDiagnostic{Summary: "Error acquiring the state lock"})
		assert.Empty(t, field(fields, "address"))
	})
}

func Test_field(t *testing.T) {
	t.Parallel()

	fields := []publicdiag.Field{{Name: "code", Value: "a"}, {Name: "code", Value: "b"}}

	t.Run("最初の同名の欄の値を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "a", field(fields, "code"))
	})

	t.Run("無ければ空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, field(fields, "reason"))
	})
}

func Test_exitFields(t *testing.T) {
	t.Parallel()

	t.Run("kind=core と終了コード", func(t *testing.T) {
		t.Parallel()

		line, _ := publicdiag.Format(exitFields(2)...)
		assert.Equal(t, "診断: kind=core; exit=2", line)
	})
}

func Test_job_tf(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, stream bool, step tfStep) (string, []byte, error) {
		t.Helper()

		h := newHarness(t, nil, step)

		var out bytes.Buffer

		got, err := h.job(t, tfOpts("apply"), &out).tf(fixture, replicaData, stream, step.args...)

		return out.String(), got, err
	}

	t.Run("0 の終了は stdout を返し、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, got, err := call(t, false, tfStep{dir: fixture, dataDir: replicaDataDir, args: []string{"output", "-json"}, out: "{}"})
		require.NoError(t, err)
		assert.Equal(t, "{}", string(got))
		assert.Empty(t, out)
	})

	t.Run("stream の失敗は diagnostic と終了コードの行を出して errTerraform", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, true, tfStep{dir: fixture, dataDir: replicaDataDir, args: []string{"apply"}, out: diagLine(t, "Error acquiring the state lock", "", ""), code: 1})
		require.ErrorIs(t, err, errTerraform)
		assert.Contains(t, err.Error(), "terraform apply")
		assert.Equal(t, "診断: kind=unparsed; summary=Error acquiring the state lock\n診断: kind=core; exit=1\n", out)
		assertPublic(t, out)
	})

	t.Run("stream でない失敗は stdout を読まず、終了コードの行だけを出す", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, false, tfStep{dir: fixture, dataDir: replicaDataDir, args: []string{"init"}, out: diagLine(t, "Error acquiring the state lock", "", ""), code: 1})
		require.ErrorIs(t, err, errTerraform)
		assert.Equal(t, "診断: kind=core; exit=1\n", out)
	})

	t.Run("起動できなければその error を返し、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, _, err := call(t, false, tfStep{dir: fixture, dataDir: replicaDataDir, args: []string{"init"}, err: errTerraform})
		require.ErrorIs(t, err, errTerraform)
		assert.Empty(t, out)
	})
}

func Test_job_tfFailed(t *testing.T) {
	t.Parallel()

	t.Run("JSON でない出力は diagnostic を出さず、終了コードの行だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := newHarness(t, nil).job(t, tfOpts("drift"), &out).tfFailed([]byte("Error: "+stateBucket), 1, "plan")
		require.ErrorIs(t, err, errTerraform)
		assert.Contains(t, err.Error(), "terraform plan")
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("error の diagnostic を1つずつ出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		raw := diagLine(t, sdkError("S3", "PutObject", 403, "AccessDenied"), "", "") + "\n" + diagLine(t, "Error acquiring the state lock", "", "")
		require.ErrorIs(t, newHarness(t, nil).job(t, tfOpts("drift"), &out).tfFailed([]byte(raw), 1, "plan"), errTerraform)
		assert.Equal(t, 3, strings.Count(out.String(), "診断: "))
		assertPublic(t, out.String())
	})
}

func Test_job_tfVars(t *testing.T) {
	t.Parallel()

	t.Run("project と region と検証の role と、その名前の boundary を渡す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, tfVarFlags, newHarness(t, nil).job(t, tfOpts("apply"), &bytes.Buffer{}).tfVars())
	})
}

func Test_job_statePath(t *testing.T) {
	t.Parallel()

	t.Run("作業ディレクトリの中", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, work+"/replica.tfstate", newHarness(t, nil).job(t, tfOpts("apply"), &bytes.Buffer{}).statePath())
	})
}

func applySteps(t *testing.T) []tfStep {
	t.Helper()

	return []tfStep{
		{dir: fixture, dataDir: replicaDataDir, args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}},
		{dir: fixture, dataDir: replicaDataDir, args: withVars("apply", "-auto-approve", "-input=false", "-json", statePathFlag)},
		{dir: fixture, dataDir: replicaDataDir, args: []string{"output", "-json", statePathFlag}, out: outputsJSON(t)},
	}
}

func Test_job_apply(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, steps ...tfStep) *harness {
		t.Helper()

		h := newHarness(t, nil, steps...)
		h.fs.files[lockPath] = []byte("lock")

		return h
	}

	recordPath := filepath.Join(work, "record.json")

	t.Run("lock を写し、init・apply・output の後に記録を書く", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)

		var out bytes.Buffer

		require.NoError(t, h.job(t, tfOpts("apply"), &out).apply())
		assert.Equal(t, "lock", string(h.fs.files[fixture+"/.terraform.lock.hcl"]))
		assert.Equal(t, []string{work}, h.fs.dirs)
		assert.JSONEq(t, toJSON(t, testRecord()), string(h.fs.files[recordPath]))
		assert.Equal(t, 0o600, int(h.fs.perms[recordPath]))
		assert.Equal(t, "✅ fixture を apply し、複製の名前を記録した\n", out.String())
		assert.Empty(t, h.aws.calls)
	})

	for name, c := range map[string]struct {
		edit func(h *harness)
	}{
		"lock を読めない":    {func(h *harness) { delete(h.fs.files, lockPath) }},
		"lock を写せない":    {func(h *harness) { h.fs.failWrite[fixture+"/.terraform.lock.hcl"] = true }},
		"作業ディレクトリを作れない": {func(h *harness) { h.fs.failMkdir = true }},
	} {
		t.Run(name+"なら terraform を起動せず errPrecondition", func(t *testing.T) {
			t.Parallel()

			h := setup(t)
			c.edit(h)

			require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), errPrecondition)
			assert.NotContains(t, h.fs.files, recordPath)
		})
	}

	t.Run("init の失敗で止まり、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)[:1]
		steps[0].code = 1
		h := setup(t, steps...)

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &out).apply(), errTerraform)
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
		assert.NotContains(t, h.fs.files, recordPath)
	})

	t.Run("apply の失敗は diagnostic を出して止まり、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)[:2]
		steps[1].code = 1
		steps[1].out = diagLine(t, "creating S3 Bucket ("+stateBucket+"): "+sdkError("S3", "CreateBucket", 403, "AccessDenied"), "", bucketAddress)
		h := setup(t, steps...)

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &out).apply(), errTerraform)
		assert.Contains(t, out.String(), "診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=CreateBucket; status=403; code=AccessDenied\n")
		assertPublic(t, out.String())
		assert.NotContains(t, h.fs.files, recordPath)
	})

	t.Run("output が空なら errOutputs で、記録を書かない", func(t *testing.T) {
		t.Parallel()

		steps := applySteps(t)
		steps[2].out = "{}"
		h := setup(t, steps...)

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), errOutputs)
		assert.NotContains(t, h.fs.files, recordPath)
	})

	t.Run("fixture の region が -region と違えば、記録を書いたうえで errRecord", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)
		o := tfOpts("apply")
		o.region = "us-east-1"

		var out bytes.Buffer

		require.ErrorIs(t, h.job(t, o, &out).apply(), errRecord)
		assert.JSONEq(t, toJSON(t, testRecord()), string(h.fs.files[recordPath]))
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("記録を書けなければ errRecord", func(t *testing.T) {
		t.Parallel()

		h := setup(t, applySteps(t)...)
		h.fs.failWrite[recordPath] = true

		require.ErrorIs(t, h.job(t, tfOpts("apply"), &bytes.Buffer{}).apply(), errRecord)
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

	t.Run("記録が無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := newHarness(t, nil).job(t, tfOpts("drift"), &bytes.Buffer{}).requireRecord()
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("読めない記録は errRecord", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.files[filepath.Join(work, "record.json")] = []byte("x")

		_, err := h.job(t, tfOpts("drift"), &bytes.Buffer{}).requireRecord()
		require.ErrorIs(t, err, errRecord)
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

	t.Run("記録の region が -region と違えば errRecord", func(t *testing.T) {
		t.Parallel()

		o := opts
		o.region = "us-east-1"

		_, found, err := newHarness(t, nil).withRecord(t, testRecord()).job(t, o, &bytes.Buffer{}).optionalRecord()
		require.ErrorIs(t, err, errRecord)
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

	plan := func(code int, out string) tfStep {
		return tfStep{dir: fixture, dataDir: replicaDataDir, args: withVars("plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag), code: code, out: out}
	}

	drift := func(t *testing.T, h *harness) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		j := h.job(t, tfOpts("drift"), &out)
		err := j.drift()

		return out.String(), err, j.r.result()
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
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ apply の直後の plan に差分がある")
	})

	t.Run("plan の失敗（1）は diagnostic を出して errTerraform", func(t *testing.T) {
		t.Parallel()

		out, err, _ := drift(t, newHarness(t, nil, plan(1, diagLine(t, "Invalid value for variable", "", ""))).withRecord(t, testRecord()))
		require.ErrorIs(t, err, errTerraform)
		assert.Equal(t, "診断: kind=unparsed; summary=Invalid value for variable\n診断: kind=core; exit=1\n", out)
	})

	t.Run("起動できなければその error", func(t *testing.T) {
		t.Parallel()

		step := plan(0, "")
		step.err = errTerraform

		_, err, _ := drift(t, newHarness(t, nil, step).withRecord(t, testRecord()))
		require.ErrorIs(t, err, errTerraform)
	})

	t.Run("記録が無ければ plan を起動せず errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err, _ := drift(t, newHarness(t, nil))
		require.ErrorIs(t, err, errPrecondition)
	})
}

func Test_job_backendWrite(t *testing.T) {
	t.Parallel()

	opts := options{mode: "backend-write", decl: "decl.json", run: thisRun, work: work, fixture: bwFixture}
	steps := func() []tfStep {
		return []tfStep{
			{dir: bwFixture, dataDir: bwDataDir, args: []string{
				"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
				"-backend-config=bucket=" + stateBucket, "-backend-config=key=workload/terraform.tfstate", "-backend-config=region=" + region,
				"-backend-config=kms_key_id=" + ownKeyARN, "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
			}},
			{dir: bwFixture, dataDir: bwDataDir, args: []string{"apply", "-auto-approve", "-input=false", "-json"}},
		}
	}

	t.Run("複製の state Bucket と鍵で init し、apply する", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		require.NoError(t, newHarness(t, nil, steps()...).withRecord(t, testRecord()).job(t, opts, &out).backendWrite())
		assert.Equal(t, "✅ backend-write の state を、複製の state Bucket の workload の key へ書いた\n", out.String())
	})

	t.Run("init の失敗で止まる", func(t *testing.T) {
		t.Parallel()

		s := steps()[:1]
		s[0].code = 1

		require.ErrorIs(t, newHarness(t, nil, s...).withRecord(t, testRecord()).job(t, opts, &bytes.Buffer{}).backendWrite(), errTerraform)
	})

	t.Run("apply の失敗は errTerraform", func(t *testing.T) {
		t.Parallel()

		s := steps()
		s[1].code = 1

		require.ErrorIs(t, newHarness(t, nil, s...).withRecord(t, testRecord()).job(t, opts, &bytes.Buffer{}).backendWrite(), errTerraform)
	})

	t.Run("記録が無ければ terraform を起動せず errPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, newHarness(t, nil).job(t, opts, &bytes.Buffer{}).backendWrite(), errPrecondition)
	})
}

func Test_job_destroy(t *testing.T) {
	t.Parallel()

	opts := func(expect string) options {
		o := tfOpts("destroy")
		o.lock, o.expect = "", expect

		return o
	}
	step := func(code int, out string) tfStep {
		return tfStep{dir: fixture, dataDir: replicaDataDir, args: withVars("destroy", "-auto-approve", "-input=false", "-json", statePathFlag), code: code, out: out}
	}
	withState := func(h *harness) *harness {
		h.fs.files[work+"/replica.tfstate"] = []byte("{}")

		return h
	}

	t.Run("1回目は BucketNotEmpty だけの失敗を期待どおりにする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		h := withState(newHarness(t, nil, step(1, toJSON(t, map[string]any{"type": "diagnostic", "diagnostic": notEmptyDiag()}))))
		j := h.job(t, opts(expectNotEmpty), &out)
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.result())
		assert.Contains(t, out.String(), "✅ 1回目の destroy は")
		assertPublic(t, out.String())
	})

	t.Run("2回目は通ることを期待どおりにする", func(t *testing.T) {
		t.Parallel()

		j := withState(newHarness(t, nil, step(0, ""))).job(t, opts(expectClean), &bytes.Buffer{})
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.result())
	})

	t.Run("JSON でない出力は終了コードの行を出して errResponse", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := withState(newHarness(t, nil, step(1, "panic: "+stateBucket))).job(t, opts(expectNotEmpty), &out).destroy()
		require.ErrorIs(t, err, errResponse)
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("起動できなければその error", func(t *testing.T) {
		t.Parallel()

		s := step(0, "")
		s.err = errTerraform

		require.ErrorIs(t, withState(newHarness(t, nil, s)).job(t, opts(expectClean), &bytes.Buffer{}).destroy(), errTerraform)
	})

	t.Run("state が無ければ、2回目は起動せずにそのことを出して通す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		j := newHarness(t, nil).job(t, opts(expectClean), &out)
		require.NoError(t, j.destroy())
		require.NoError(t, j.r.result())
		assert.Equal(t, "⚠️ fixture の state が無いので destroy を起動しない（作られた資源は residue が照らす）\n", out.String())
	})

	t.Run("state が無ければ、1回目は起動せず errPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, newHarness(t, nil).job(t, opts(expectNotEmpty), &bytes.Buffer{}).destroy(), errPrecondition)
	})

	t.Run("state を読めなければ起動せず errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.failRead[work+"/replica.tfstate"] = true

		require.ErrorIs(t, h.job(t, opts(expectClean), &bytes.Buffer{}).destroy(), errPrecondition)
	})
}

func Test_checkDestroy(t *testing.T) {
	t.Parallel()

	other := tfDiagnostic{Severity: "error", Summary: sdkError("S3", "DeleteBucket", 403, "AccessDenied"), Address: bucketAddress}
	unparsed := tfDiagnostic{Severity: "error", Summary: "deleting " + stateBucket}

	check := func(t *testing.T, expect string, code int, diags ...tfDiagnostic) (string, error) {
		t.Helper()

		return runCheck(t, func(r *report) { checkDestroy(r, expect, code, diags) })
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
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 1回目の destroy が通った")
	})

	t.Run("1回目: 失敗して diagnostic が無ければ NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ destroy が失敗し、error の diagnostic が無い\n診断: kind=core; exit=1")
	})

	t.Run("1回目: BucketNotEmpty のほかの理由が混じれば、その理由を出して NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1, notEmptyDiag(), other)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 1回目の destroy が、版の残る Bucket の BucketNotEmpty のほかの理由で失敗した\n診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=DeleteBucket; status=403; code=AccessDenied\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("1回目: 読めない理由も NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, expectNotEmpty, 1, unparsed)
		require.ErrorIs(t, err, errNG)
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
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ destroy が失敗した\n診断: kind=api-error")
		assert.NotContains(t, out, "✅")
	})

	t.Run("2回目: 失敗して diagnostic が無ければ NG", func(t *testing.T) {
		t.Parallel()

		_, err := check(t, expectClean, 1)
		require.ErrorIs(t, err, errNG)
	})
}
