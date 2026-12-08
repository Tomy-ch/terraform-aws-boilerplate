package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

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

// tf は、fixture の TF_DATA_DIR（replica.FixtureData）で terraform を起動します。
func (j *job) tf(dir string, stream bool, args ...string) ([]byte, error) {
	return replica.Terraform(j.d.terraform, j.r, j.o.work, dir, replica.FixtureData, stream, args...)
}

// tfVars は、fixture の入力。project と、宣言の fixture_vars が名指す variable だけを、replica.FixtureVarNames の順で渡す
// （fixture が宣言しない variable の -var は、terraform が error にする）。boundary は検証の role の名前に -boundary を
// 続けた customer managed policy。
func (j *job) tfVars() []string {
	values := map[string]string{
		replica.FixtureVarIntegrationRoleARN:     j.o.roleARN,
		replica.FixtureVarPermissionsBoundaryARN: strings.Replace(j.o.roleARN, ":role/", ":policy/", 1) + "-boundary",
	}

	vars := []string{"-var=project=" + j.o.run}

	for _, name := range replica.FixtureVarNames() {
		if slices.Contains(j.decl.FixtureVars, name) {
			vars = append(vars, "-var="+name+"="+values[name])
		}
	}

	return vars
}

func (j *job) statePath() string {
	return filepath.Join(j.o.work, replica.FixtureState)
}

// apply は、正本の lock を fixture へ写し、fixture を作業ディレクトリの local の state で init・apply し、output から
// 記録を書きます。
func (j *job) apply() error {
	lock, err := j.d.readFile(j.o.lock)
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "provider の版の正本の lock を読めません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.fixture, tflock.LockFile), lock, 0o644); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "fixture へ lock を写せません")
	}

	if err := j.d.mkdirAll(j.o.work, 0o700); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "作業ディレクトリを作れません")
	}

	// residue は、空の一覧を受ける種類の空を、記録と正の対照の結果で裏づける。資源を作る前に、前の記録の run の結果を残さない。
	if declaresEmptyOK(j.decl) {
		if err := replica.WriteResult(j.d.files(), j.o.work, replica.StepPresent, 2); err != nil {
			return err
		}
	}

	// 正の対照が見た ID の一覧も、前の run のものを残さない。
	if slices.ContainsFunc(idKinds(j.decl), func(k replica.Kind) bool { return k.Identity == replica.ByMembership }) {
		if err := j.d.remove(filepath.Join(j.o.work, replica.ObservedFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrap(replica.ErrPrecondition, "前の run の、正の対照が見た ID の一覧を消せません")
		}
	}

	if _, err := j.tf(j.o.fixture, false, "init", "-input=false", "-lockfile=readonly", "-no-color"); err != nil {
		return err
	}

	args := append([]string{"apply", "-auto-approve", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)
	if _, err := j.tf(j.o.fixture, true, args...); err != nil {
		return err
	}

	out, err := j.tf(j.o.fixture, false, "output", "-json", "-state="+j.statePath())
	if err != nil {
		return err
	}

	rec, err := replica.RecordFromOutputs(out, j.o.run, j.decl)
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return xerrors.Wrap(replica.ErrRecord, "記録を組めません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.work, replica.RecordFile), append(raw, '\n'), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrRecord, "記録を書けません")
	}

	// 記録は後の段が消すために書いてから、fixture のリテラルの region と -region の食い違いで落とす。
	if rec.Region != j.o.region {
		return xerrors.Wrap(replica.ErrRecord, "fixture の region が -region と違う")
	}

	j.r.OK("fixture を apply し、複製の名前を記録した")

	return nil
}

// requireRecord は、記録を読みます。記録が無ければ replica.ErrPrecondition にし、-region があれば記録の region と比べる。
func (j *job) requireRecord() (replica.Record, error) {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return replica.Record{}, err
	}

	if !found {
		return replica.Record{}, xerrors.Wrap(replica.ErrPrecondition, "apply の記録が無い")
	}

	return rec, nil
}

// optionalRecord は、記録を読みます。記録が無ければ false を返し、-region があれば記録の region と比べる。
func (j *job) optionalRecord() (replica.Record, bool, error) {
	rec, found, err := replica.ReadRecord(j.d.readFile, j.o.work, j.o.run, j.decl)
	if err != nil || !found {
		return replica.Record{}, false, err
	}

	if j.o.region != "" && rec.Region != j.o.region {
		return replica.Record{}, false, xerrors.Wrap(replica.ErrRecord, "記録の region が -region と違う")
	}

	return rec, true, nil
}

// drift は、apply の直後の plan が差分を持たないこと（読み戻しの差分が無いこと）を確かめます。
func (j *job) drift() error {
	if _, err := j.requireRecord(); err != nil {
		return err
	}

	args := append([]string{"plan", "-detailed-exitcode", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)

	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replica.FixtureData), args...)
	if err != nil {
		return err
	}

	switch code {
	case 0:
		j.r.OK("apply の直後の plan に差分が無い", replica.ExitFields(code)...)
	case 2:
		j.r.Fail("apply の直後の plan に差分がある（読み戻しが宣言と違う）", replica.ExitFields(code)...)
	default:
		return replica.TerraformFailed(j.r, out, code, "plan")
	}

	return nil
}

// destroy は、fixture を destroy し、-expect の結果と照らします。state が無ければ（apply が何も作らなかった）起動せず、
// そのことを出す。
func (j *job) destroy() error {
	if _, err := j.d.readFile(j.statePath()); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrap(replica.ErrPrecondition, "fixture の state を読めません")
		}

		if j.o.expect == expectNotEmpty {
			return xerrors.Wrap(replica.ErrPrecondition, "fixture の state が無い（apply が何も作っていない）")
		}

		j.r.Note("fixture の state が無いので destroy を起動しない（作られた資源は residue が照らす）")

		return nil
	}

	args := append([]string{"destroy", "-auto-approve", "-input=false", "-json", "-state=" + j.statePath()}, j.tfVars()...)

	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replica.FixtureData), args...)
	if err != nil {
		return err
	}

	diags, err := replica.TFErrors(out)
	if err != nil {
		j.r.Line("", replica.ExitFields(code))

		return err
	}

	checkDestroy(j.r, j.o.expect, code, diags)

	return nil
}

// checkDestroy は、destroy の終了コードと error の diagnostic を -expect と照らします。not-empty は、失敗し、error が
// すべて版の残る Bucket の削除の BucketNotEmpty であることを、clean は通ったことを期待する。
func checkDestroy(r *replica.Report, expect string, code int, diags []replica.TFDiagnostic) {
	if code == 0 {
		if expect == expectClean {
			r.OK("destroy が通った", replica.ExitFields(code)...)
		} else {
			r.Fail("1回目の destroy が通った（版の残る Bucket の削除を force_destroy = false が止めていない）", replica.ExitFields(code)...)
		}

		return
	}

	if len(diags) == 0 {
		r.Fail("destroy が失敗し、error の diagnostic が無い", replica.ExitFields(code)...)

		return
	}

	notEmpty := 0

	for _, d := range diags {
		fields, ok := replica.DiagFields(d)
		switch {
		case ok && expect == expectNotEmpty:
			notEmpty++
		case expect == expectNotEmpty:
			r.Fail("1回目の destroy が、版の残る Bucket の BucketNotEmpty のほかの理由で失敗した", fields...)
		default:
			r.Fail("destroy が失敗した", fields...)
		}
	}

	if notEmpty == len(diags) {
		r.OK("1回目の destroy は、版の残る Bucket の削除の BucketNotEmpty だけで止まった",
			publicdiag.Field{Name: "kind", Value: "api-error"}, publicdiag.Field{Name: "code", Value: "BucketNotEmpty"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(notEmpty)})
	}
}
