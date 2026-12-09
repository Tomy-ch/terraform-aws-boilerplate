package replica

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strconv"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// fixture の、作業ディレクトリからの相対の名前。driver（scripts/replica-test）と、fixture に terraform を起動する段
// （Stage.FixtureTerraform）が、同じ state と同じ TF_DATA_DIR を使う。どちらも作業ディレクトリに置き、リポジトリの木へ書かない。
const (
	// FixtureState は、fixture の local の state。
	FixtureState = "replica.tfstate"
	// FixtureData は、fixture の TF_DATA_DIR。
	FixtureData = "replica"
)

// ReplicaFixture は、検証の driver が複製を作る fixture の directory の名前（usecases/<usecase>/tests/integration/ の下。
// ADR-0102 決定12 の検証の fixture の置き場）。
const ReplicaFixture = "replica"

// ErrTerraform は、terraform を起動できないか、0 でない終了で終えたことを表します。
var ErrTerraform = xerrors.New("❌ terraform が失敗しました")

// TerraformFunc は、dir で terraform を TF_DATA_DIR を dataDir にして起動し、stdout と終了コードを返します。起動
// できなかったときだけ error を返す。
type TerraformFunc func(dir, dataDir string, args ...string) ([]byte, int, error)

// HostTerraform は、bin を子プロセスとして起動する TerraformFunc を返します。資格情報は呼び出し元の環境（検証の
// role）のものを渡す。stderr は読まない（公開の面へ写されうる）。
func HostTerraform(bin string) TerraformFunc {
	return func(dir, dataDir string, args ...string) ([]byte, int, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, 0, xerrors.Wrap(ErrTerraform, "terraform が見つかりません")
		}

		var stdout bytes.Buffer

		cmd := &exec.Cmd{
			Path: path, Args: append([]string{bin}, args...), Dir: dir, Stdout: &stdout,
			Env: append(os.Environ(), "TF_DATA_DIR="+dataDir, "TF_IN_AUTOMATION=1", "TF_INPUT=0", "CHECKPOINT_DISABLE=1"),
		}

		var exit *exec.ExitError

		switch err := cmd.Run(); {
		case errors.As(err, &exit):
			return stdout.Bytes(), exit.ExitCode(), nil
		case err != nil:
			return nil, 0, xerrors.Wrap(ErrTerraform, "terraform を起動できません")
		}

		return stdout.Bytes(), 0, nil
	}
}

// TFDiagnostic は、`-json` の出力の diagnostic の行の欄のうち、公開の行を組むのに読むもの。
type TFDiagnostic struct {
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail"`
	Address  string `json:"address"`
}

// TFErrors は、`-json` の出力の各行から error の diagnostic を返します。JSON でない行は ErrResponse にする。
func TFErrors(out []byte) ([]TFDiagnostic, error) {
	var diags []TFDiagnostic

	s := bufio.NewScanner(bytes.NewReader(out))
	s.Buffer(nil, 1<<24)

	for s.Scan() {
		if len(bytes.TrimSpace(s.Bytes())) == 0 {
			continue
		}

		var l struct {
			Type       string        `json:"type"`
			Diagnostic *TFDiagnostic `json:"diagnostic"`
		}
		if err := json.Unmarshal(s.Bytes(), &l); err != nil || l.Type == "" {
			return nil, xerrors.Wrap(ErrResponse, "terraform の -json の行")
		}

		if l.Type == "diagnostic" && l.Diagnostic != nil && l.Diagnostic.Severity == "error" {
			diags = append(diags, *l.Diagnostic)
		}
	}

	if s.Err() != nil {
		return nil, xerrors.Wrap(ErrResponse, "terraform の -json の行")
	}

	return diags, nil
}

// DiagFields は、error の diagnostic の公開の欄と、版の残る Bucket の削除の失敗（S3 の DeleteBucket の BucketNotEmpty）
// かを返します。summary と detail の固定の位置から AWS の error を取り、取れなければ kind=unparsed と、文法に当たる
// ときだけ summary を出す。address の key は伏せる。
func DiagFields(d TFDiagnostic) ([]publicdiag.Field, bool) {
	fields, ok := publicdiag.SDK(d.Summary)
	if !ok {
		fields, ok = publicdiag.SDK(d.Detail)
	}

	notEmpty := ok && Field(fields, "service") == "S3" && Field(fields, "operation") == "DeleteBucket" && Field(fields, "code") == "BucketNotEmpty"

	if !ok {
		fields = []publicdiag.Field{{Name: "kind", Value: "unparsed"}, {Name: "summary", Value: d.Summary}}
	}

	if d.Address != "" {
		fields = append(fields, publicdiag.Field{Name: "address", Value: publicdiag.MaskAddress(d.Address, func(string) bool { return false })})
	}

	return fields, notEmpty
}

// ExitFields は、terraform の終了コードの公開の欄を返します。
func ExitFields(code int) []publicdiag.Field {
	return []publicdiag.Field{{Name: "kind", Value: "core"}, {Name: "exit", Value: strconv.Itoa(code)}}
}

// Terraform は、terraform を dir で、TF_DATA_DIR を作業ディレクトリ work の下の data にして起動し、0 でない終了なら
// TerraformFailed にします。stream は args が -json の行を出す起動か。
func Terraform(tf TerraformFunc, r *Report, work, dir, data string, stream bool, args ...string) ([]byte, error) {
	out, code, err := tf(dir, tfexec.DataDir(work, data), args...)
	if err != nil {
		return nil, err
	}

	if code == 0 {
		return out, nil
	}

	if !stream {
		out = nil
	}

	return nil, TerraformFailed(r, out, code, args[0])
}

// TerraformFailed は、out の error の diagnostic と終了コードを診断の行で出し、ErrTerraform を返します。out が -json の
// 行でなければ diagnostic の行を出さない。
func TerraformFailed(r *Report, out []byte, code int, step string) error {
	if diags, err := TFErrors(out); err == nil {
		for _, d := range diags {
			fields, _ := DiagFields(d)
			r.Line("", fields)
		}
	}

	r.Line("", ExitFields(code))

	return xerrors.Wrap(ErrTerraform, "terraform "+step)
}
