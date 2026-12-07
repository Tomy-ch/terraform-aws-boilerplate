package replica_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	replicaDataDir = work + "/replica"
	bucketAddress  = "module.state_backend.module.s3.aws_s3_bucket.this"
)

func notEmptyDiag() replica.TFDiagnostic {
	return replica.TFDiagnostic{
		Severity: "error", Summary: "deleting S3 Bucket (" + stateBucket + "): " + sdkError("S3", "DeleteBucket", 409, "BucketNotEmpty"),
		Address: bucketAddress,
	}
}

func TestHostTerraform(t *testing.T) {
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

		out, code, err := replica.HostTerraform(tool(t))(dir, "/data/replica", "plan", "-json")
		require.NoError(t, err)
		assert.Equal(t, 0, code)
		assert.Equal(t, resolved+"|/data/replica|1|0|1|plan -json\n", string(out))
	})

	t.Run("0 でない終了は終了コードで返し、error にせず、stderr を入れない", func(t *testing.T) {
		t.Parallel()

		out, code, err := replica.HostTerraform(tool(t))(t.TempDir(), "/data", "fail")
		require.NoError(t, err)
		assert.Equal(t, 3, code)
		assert.NotContains(t, string(out), "111111111111")
	})

	t.Run("terraform が無ければ replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		_, _, err := replica.HostTerraform(filepath.Join(t.TempDir(), "absent"))(t.TempDir(), "/data", "plan")
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	t.Run("dir が無ければ起動できず replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		_, _, err := replica.HostTerraform(tool(t))(filepath.Join(t.TempDir(), "absent"), "/data", "plan")
		require.ErrorIs(t, err, replica.ErrTerraform)
	})
}

func TestTFErrors(t *testing.T) {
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

		diags, err := replica.TFErrors([]byte(out))
		require.NoError(t, err)
		assert.Equal(t, []replica.TFDiagnostic{{Severity: "error", Summary: "s", Detail: "d", Address: bucketAddress}}, diags)
	})

	t.Run("空の出力は0件", func(t *testing.T) {
		t.Parallel()

		diags, err := replica.TFErrors(nil)
		require.NoError(t, err)
		assert.Empty(t, diags)
	})

	for name, out := range map[string]string{
		"JSON でない行":             "Error: x",
		"type の無い行":             `{"diagnostic":{"severity":"error"}}`,
		"途中の JSON でない行":         diagLine(t, "s", "", "") + "\npanic: x",
		"読める長さの上限（16MiB）を超える1行": `{"type":"version","pad":"` + strings.Repeat("x", 1<<24) + `"}`,
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := replica.TFErrors([]byte(out))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func TestDiagFields(t *testing.T) {
	t.Parallel()

	t.Run("summary の AWS の error と address を取り、版の残る Bucket の削除と判じる", func(t *testing.T) {
		t.Parallel()

		fields, notEmpty := replica.DiagFields(notEmptyDiag())
		assert.True(t, notEmpty)
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, "診断: kind=api-error; address="+bucketAddress+"; service=S3; operation=DeleteBucket; status=409; code=BucketNotEmpty", line)
		assert.Zero(t, masked)
	})

	t.Run("summary に無ければ detail から取る", func(t *testing.T) {
		t.Parallel()

		fields, notEmpty := replica.DiagFields(replica.TFDiagnostic{Summary: "deleting S3 Bucket (" + stateBucket + ")", Detail: sdkError("S3", "DeleteBucket", 409, "BucketNotEmpty")})
		assert.True(t, notEmpty)
		assert.Equal(t, "BucketNotEmpty", replica.Field(fields, "code"))
	})

	for name, d := range map[string]replica.TFDiagnostic{
		"別の code":         {Summary: sdkError("S3", "DeleteBucket", 403, "AccessDenied")},
		"別の operation":    {Summary: sdkError("S3", "DeleteObject", 409, "BucketNotEmpty")},
		"別の service":      {Summary: sdkError("KMS", "DeleteBucket", 409, "BucketNotEmpty")},
		"AWS の error でない": {Summary: "Error acquiring the state lock"},
	} {
		t.Run(name+"は版の残る Bucket の削除と判じない", func(t *testing.T) {
			t.Parallel()

			_, notEmpty := replica.DiagFields(d)
			assert.False(t, notEmpty)
		})
	}

	t.Run("AWS の error でなければ unparsed と、文法に当たる summary を出す", func(t *testing.T) {
		t.Parallel()

		fields, _ := replica.DiagFields(replica.TFDiagnostic{Summary: "Error acquiring the state lock"})
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, "診断: kind=unparsed; summary=Error acquiring the state lock", line)
		assert.Zero(t, masked)
	})

	t.Run("文法に当たらない summary と address の key は伏せる", func(t *testing.T) {
		t.Parallel()

		fields, _ := replica.DiagFields(replica.TFDiagnostic{Summary: "creating " + stateBucket, Address: `module.x["` + thisRun + `"].aws_s3_bucket.this`})
		line, masked := publicdiag.Format(fields...)
		assert.Equal(t, `診断: kind=unparsed; address=module.x`+publicdiag.MaskedKey+`.aws_s3_bucket.this`, line)
		assert.Equal(t, 1, masked)
	})

	t.Run("address が無ければ欄に入れない", func(t *testing.T) {
		t.Parallel()

		fields, _ := replica.DiagFields(replica.TFDiagnostic{Summary: "Error acquiring the state lock"})
		assert.Empty(t, replica.Field(fields, "address"))
	})
}

func TestExitFields(t *testing.T) {
	t.Parallel()

	t.Run("kind=core と終了コード", func(t *testing.T) {
		t.Parallel()

		line, _ := publicdiag.Format(replica.ExitFields(2)...)
		assert.Equal(t, "診断: kind=core; exit=2", line)
	})
}

func TestTerraform(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, stream bool, step replicatest.TFStep) (string, []byte, error) {
		t.Helper()

		tf := replicatest.NewFakeTF(t, step)

		var out bytes.Buffer

		got, err := replica.Terraform(tf.Run, replica.NewReport(&out), work, fixture, "replica", stream, step.Args...)
		assert.Equal(t, 1, tf.Used())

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

func TestTerraformFailed(t *testing.T) {
	t.Parallel()

	t.Run("JSON でない出力は diagnostic を出さず、終了コードの行だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := replica.TerraformFailed(replica.NewReport(&out), []byte("Error: "+stateBucket), 1, "plan")
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, err.Error(), "terraform plan")
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("error の diagnostic を1つずつ出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		raw := diagLine(t, sdkError("S3", "PutObject", 403, "AccessDenied"), "", "") + "\n" + diagLine(t, "Error acquiring the state lock", "", "")
		require.ErrorIs(t, replica.TerraformFailed(replica.NewReport(&out), []byte(raw), 1, "plan"), replica.ErrTerraform)
		assert.Equal(t, 3, strings.Count(out.String(), "診断: "))
		assertPublic(t, out.String())
	})
}
