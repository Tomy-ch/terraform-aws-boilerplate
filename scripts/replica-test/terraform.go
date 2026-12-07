package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tflock"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// destroy の -expect の値。1回目は Bucket Policy を消した後に版の残る Bucket の削除で止まり、版と delete marker を
// 消した後の2回目は通る（force_destroy = false を上書きしない）。
const (
	expectNotEmpty = "not-empty"
	expectClean    = "clean"
)

// 目的ごとの TF_DATA_DIR の、作業ディレクトリからの相対の名前。
const (
	replicaData      = "replica"
	backendWriteData = "backend-write"
)

const workloadStateKey = "workload/terraform.tfstate"

var errTerraform = xerrors.New("❌ terraform が失敗しました")

// terraformFunc は、dir で terraform を TF_DATA_DIR を dataDir にして起動し、stdout と終了コードを返します。起動
// できなかったときだけ error を返す。
type terraformFunc func(dir, dataDir string, args ...string) ([]byte, int, error)

// hostTerraform は、bin を子プロセスとして起動する terraformFunc を返します。資格情報は呼び出し元の環境（検証の
// role）のものを渡す。stderr は読まない（公開の面へ写されうる）。
func hostTerraform(bin string) terraformFunc {
	return func(dir, dataDir string, args ...string) ([]byte, int, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, 0, xerrors.Wrap(errTerraform, "terraform が見つかりません")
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
			return nil, 0, xerrors.Wrap(errTerraform, "terraform を起動できません")
		}

		return stdout.Bytes(), 0, nil
	}
}

// tfDiagnostic は、`-json` の出力の diagnostic の行の欄のうち、公開の行を組むのに読むもの。
type tfDiagnostic struct {
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail"`
	Address  string `json:"address"`
}

// tfErrors は、`-json` の出力の各行から error の diagnostic を返します。JSON でない行は errResponse にする。
func tfErrors(out []byte) ([]tfDiagnostic, error) {
	var diags []tfDiagnostic

	s := bufio.NewScanner(bytes.NewReader(out))
	s.Buffer(nil, 1<<24)

	for s.Scan() {
		if len(bytes.TrimSpace(s.Bytes())) == 0 {
			continue
		}

		var l struct {
			Type       string        `json:"type"`
			Diagnostic *tfDiagnostic `json:"diagnostic"`
		}
		if err := json.Unmarshal(s.Bytes(), &l); err != nil || l.Type == "" {
			return nil, xerrors.Wrap(errResponse, "terraform の -json の行")
		}

		if l.Type == "diagnostic" && l.Diagnostic != nil && l.Diagnostic.Severity == "error" {
			diags = append(diags, *l.Diagnostic)
		}
	}

	if s.Err() != nil {
		return nil, xerrors.Wrap(errResponse, "terraform の -json の行")
	}

	return diags, nil
}

// diagFields は、error の diagnostic の公開の欄と、版の残る Bucket の削除の失敗（S3 の DeleteBucket の BucketNotEmpty）
// かを返します。summary と detail の固定の位置から AWS の error を取り、取れなければ kind=unparsed と、文法に当たる
// ときだけ summary を出す。address の key は伏せる。
func diagFields(d tfDiagnostic) ([]publicdiag.Field, bool) {
	fields, ok := publicdiag.SDK(d.Summary)
	if !ok {
		fields, ok = publicdiag.SDK(d.Detail)
	}

	notEmpty := ok && field(fields, "service") == "S3" && field(fields, "operation") == "DeleteBucket" && field(fields, "code") == "BucketNotEmpty"

	if !ok {
		fields = []publicdiag.Field{{Name: "kind", Value: "unparsed"}, {Name: "summary", Value: d.Summary}}
	}

	if d.Address != "" {
		fields = append(fields, publicdiag.Field{Name: "address", Value: publicdiag.MaskAddress(d.Address, func(string) bool { return false })})
	}

	return fields, notEmpty
}

func field(fields []publicdiag.Field, name string) string {
	for _, f := range fields {
		if f.Name == name {
			return f.Value
		}
	}

	return ""
}

func exitFields(code int) []publicdiag.Field {
	return []publicdiag.Field{{Name: "kind", Value: "core"}, {Name: "exit", Value: strconv.Itoa(code)}}
}

// tf は、terraform を起動し、0 でない終了なら tfFailed にします。stream は args が -json の行を出す起動か。
func (j *job) tf(dir, data string, stream bool, args ...string) ([]byte, error) {
	out, code, err := j.d.terraform(dir, tfexec.DataDir(j.o.work, data), args...)
	if err != nil {
		return nil, err
	}

	if code == 0 {
		return out, nil
	}

	if !stream {
		out = nil
	}

	return nil, j.tfFailed(out, code, args[0])
}

// tfFailed は、out の error の diagnostic と終了コードを診断の行で出し、errTerraform を返します。out が -json の
// 行でなければ diagnostic の行を出さない。
func (j *job) tfFailed(out []byte, code int, step string) error {
	if diags, err := tfErrors(out); err == nil {
		for _, d := range diags {
			fields, _ := diagFields(d)
			j.r.line("", fields)
		}
	}

	j.r.line("", exitFields(code))

	return xerrors.Wrap(errTerraform, "terraform "+step)
}

// tfVars は、fixture の入力。boundary は検証の role の名前に -boundary を続けた customer managed policy。
func (j *job) tfVars() []string {
	boundary := strings.Replace(j.o.roleARN, ":role/", ":policy/", 1) + "-boundary"

	return []string{
		"-var=project=" + j.o.run, "-var=integration_role_arn=" + j.o.roleARN, "-var=permissions_boundary_arn=" + boundary,
	}
}

func (j *job) statePath() string {
	return filepath.Join(j.o.work, stateFile)
}

// apply は、正本の lock を fixture へ写し、fixture を作業ディレクトリの local の state で init・apply し、output から
// 記録を書きます。
func (j *job) apply() error {
	lock, err := j.d.readFile(j.o.lock)
	if err != nil {
		return xerrors.Wrap(errPrecondition, "provider の版の正本の lock を読めません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.fixture, tflock.LockFile), lock, 0o644); err != nil {
		return xerrors.Wrap(errPrecondition, "fixture へ lock を写せません")
	}

	if err := j.d.mkdirAll(j.o.work, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "作業ディレクトリを作れません")
	}

	if _, err := j.tf(j.o.fixture, replicaData, false, "init", "-input=false", "-lockfile=readonly", "-no-color"); err != nil {
		return err
	}

	args := append([]string{"apply", "-auto-approve", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)
	if _, err := j.tf(j.o.fixture, replicaData, true, args...); err != nil {
		return err
	}

	out, err := j.tf(j.o.fixture, replicaData, false, "output", "-json", "-state="+j.statePath())
	if err != nil {
		return err
	}

	rec, err := recordFromOutputs(out, j.o.run, j.decl)
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return xerrors.Wrap(errRecord, "記録を組めません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.work, recordFile), append(raw, '\n'), 0o600); err != nil {
		return xerrors.Wrap(errRecord, "記録を書けません")
	}

	// 記録は後の段が消すために書いてから、fixture のリテラルの region と -region の食い違いで落とす。
	if rec.Region != j.o.region {
		return xerrors.Wrap(errRecord, "fixture の region が -region と違う")
	}

	j.r.ok("fixture を apply し、複製の名前を記録した")

	return nil
}

// requireRecord は、記録を読みます。記録が無ければ errPrecondition にし、-region があれば記録の region と比べる。
func (j *job) requireRecord() (record, error) {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return record{}, err
	}

	if !found {
		return record{}, xerrors.Wrap(errPrecondition, "apply の記録が無い")
	}

	return rec, nil
}

// optionalRecord は、記録を読みます。記録が無ければ false を返し、-region があれば記録の region と比べる。
func (j *job) optionalRecord() (record, bool, error) {
	rec, found, err := readRecord(j.d.readFile, j.o.work, j.o.run, j.decl)
	if err != nil || !found {
		return record{}, false, err
	}

	if j.o.region != "" && rec.Region != j.o.region {
		return record{}, false, xerrors.Wrap(errRecord, "記録の region が -region と違う")
	}

	return rec, true, nil
}

// drift は、apply の直後の plan が差分を持たないこと（読み戻しの差分が無いこと）を確かめます。
func (j *job) drift() error {
	if _, err := j.requireRecord(); err != nil {
		return err
	}

	args := append([]string{"plan", "-detailed-exitcode", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)

	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replicaData), args...)
	if err != nil {
		return err
	}

	switch code {
	case 0:
		j.r.ok("apply の直後の plan に差分が無い", exitFields(code)...)
	case 2:
		j.r.fail("apply の直後の plan に差分がある（読み戻しが宣言と違う）", exitFields(code)...)
	default:
		return j.tfFailed(out, code, "plan")
	}

	return nil
}

// backendWrite は、backend-write の構成を、複製の state Bucket の workload の key と複製の state の鍵と lock file で
// init・apply し、state と lock file を書きます。書いたものの暗号化は e2e が読み直す。
func (j *job) backendWrite() error {
	rec, err := j.requireRecord()
	if err != nil {
		return err
	}

	init := []string{
		"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
		"-backend-config=bucket=" + rec.Outputs["state_bucket_name"], "-backend-config=key=" + workloadStateKey, "-backend-config=region=" + rec.Region,
		"-backend-config=kms_key_id=" + rec.Outputs["state_key_arn"], "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
	}
	if _, err := j.tf(j.o.fixture, backendWriteData, false, init...); err != nil {
		return err
	}

	if _, err := j.tf(j.o.fixture, backendWriteData, true, "apply", "-auto-approve", "-input=false", "-json"); err != nil {
		return err
	}

	j.r.ok("backend-write の state を、複製の state Bucket の workload の key へ書いた")

	return nil
}

// destroy は、fixture を destroy し、-expect の結果と照らします。state が無ければ（apply が何も作らなかった）起動せず、
// そのことを出す。
func (j *job) destroy() error {
	if _, err := j.d.readFile(j.statePath()); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrap(errPrecondition, "fixture の state を読めません")
		}

		if j.o.expect == expectNotEmpty {
			return xerrors.Wrap(errPrecondition, "fixture の state が無い（apply が何も作っていない）")
		}

		j.r.note("fixture の state が無いので destroy を起動しない（作られた資源は residue が照らす）")

		return nil
	}

	args := append([]string{"destroy", "-auto-approve", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)

	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replicaData), args...)
	if err != nil {
		return err
	}

	diags, err := tfErrors(out)
	if err != nil {
		j.r.line("", exitFields(code))

		return err
	}

	checkDestroy(j.r, j.o.expect, code, diags)

	return nil
}

// checkDestroy は、destroy の終了コードと error の diagnostic を -expect と照らします。not-empty は、失敗し、error が
// すべて版の残る Bucket の削除の BucketNotEmpty であることを、clean は通ったことを期待する。
func checkDestroy(r *report, expect string, code int, diags []tfDiagnostic) {
	if code == 0 {
		if expect == expectClean {
			r.ok("destroy が通った", exitFields(code)...)
		} else {
			r.fail("1回目の destroy が通った（版の残る Bucket の削除を force_destroy = false が止めていない）", exitFields(code)...)
		}

		return
	}

	if len(diags) == 0 {
		r.fail("destroy が失敗し、error の diagnostic が無い", exitFields(code)...)

		return
	}

	notEmpty := 0

	for _, d := range diags {
		fields, ok := diagFields(d)
		switch {
		case ok && expect == expectNotEmpty:
			notEmpty++
		case expect == expectNotEmpty:
			r.fail("1回目の destroy が、版の残る Bucket の BucketNotEmpty のほかの理由で失敗した", fields...)
		default:
			r.fail("destroy が失敗した", fields...)
		}
	}

	if notEmpty == len(diags) {
		r.ok("1回目の destroy は、版の残る Bucket の削除の BucketNotEmpty だけで止まった",
			publicdiag.Field{Name: "kind", Value: "api-error"}, publicdiag.Field{Name: "code", Value: "BucketNotEmpty"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(notEmpty)})
	}
}
