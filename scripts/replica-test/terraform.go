package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/tfexec"
	"terraform-aws-boilerplate/scripts/lib/tflock"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// destroy の -expect の値。1回目は Bucket Policy を消した後に版の残る Bucket の削除で止まり、版と delete marker を
// 消した後の2回目は通る（force_destroy = false を上書きしない）。
const (
	expectNotEmpty = "not-empty"
	expectClean    = "clean"
)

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

// drift は、apply の直後の plan が差分を持たないこと（読み戻しの差分が無いこと）を確かめます。差分があれば、保存した plan
// から、差分の資源ごとに address・action・違う最上位の属性の名前を出す（値は出さない）。
func (j *job) drift() error {
	if _, err := j.requireRecord(); err != nil {
		return err
	}

	planFile := filepath.Join(j.o.work, driftPlan)
	args := append([]string{"plan", "-detailed-exitcode", "-input=false", "-json", "-state=" + j.statePath(), "-out=" + planFile}, j.tfVars()...)

	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replica.FixtureData), args...)
	if err != nil {
		return err
	}

	switch code {
	case 0:
		j.r.OK("apply の直後の plan に差分が無い", replica.ExitFields(code)...)
	case 2:
		j.r.Fail("apply の直後の plan に差分がある（読み戻しが宣言と違う）", replica.ExitFields(code)...)

		// 差分の資源を読めなくても、判定は差分ありの NG のまま（結果を「判定できない」へ変えない）。
		if err := j.driftChanges(planFile); err != nil {
			j.r.Note("保存した plan から差分の資源を読めない")
		}
	default:
		return replica.TerraformFailed(j.r, out, code, "plan")
	}

	return nil
}

// driftPlan は、drift が plan を保存する、作業ディレクトリの中のファイルの名前です。
const driftPlan = "drift.tfplan"

// planChange は、`terraform show -json` の plan の変更の欄のうち、診断に読むもの。
type planChange struct {
	Actions      []string        `json:"actions"`
	Before       json.RawMessage `json:"before"`
	After        json.RawMessage `json:"after"`
	AfterUnknown json.RawMessage `json:"after_unknown"`
	Importing    json.RawMessage `json:"importing"`
}

type planResourceChange struct {
	Address         string      `json:"address"`
	PreviousAddress string      `json:"previous_address"`
	Change          *planChange `json:"change"`
}

// planActions は、Terraform の JSON の plan が書く actions の組と、診断の change の欄の語。
var planActions = map[string]string{
	"no-op": "", "create": "create", "read": "read", "update": "update", "delete": "delete", "forget": "forget",
	"delete,create": "delete-create", "create,delete": "create-delete",
}

// driftChanges は、保存した plan を `terraform show -json` で読み、Terraform の外での変更（kind=drift）と、計画した
// 変更（kind=change）を1つずつ診断の行に出します。no-op は出さない。差分を1つも読めなければ、検査が何も見ていないので
// replica.ErrResponse にする。
func (j *job) driftChanges(planFile string) error {
	out, code, err := j.d.terraform(j.o.fixture, tfexec.DataDir(j.o.work, replica.FixtureData), "show", "-json", planFile)
	if err != nil {
		return err
	}

	if code != 0 {
		j.r.Line("", replica.ExitFields(code))

		return xerrors.Wrap(replica.ErrTerraform, "terraform show")
	}

	var plan struct {
		ResourceDrift   []planResourceChange   `json:"resource_drift"`
		ResourceChanges []planResourceChange   `json:"resource_changes"`
		OutputChanges   map[string]*planChange `json:"output_changes"`
	}
	if err := json.Unmarshal(out, &plan); err != nil {
		return xerrors.Wrap(replica.ErrResponse, "terraform show -json の plan")
	}

	shown := 0
	// moved は address と違う previous_address を持つ変更、resource は output でない変更（output の値の key は属性の名前でない）。
	emit := func(kind, address string, moved, resource bool, c *planChange) error {
		if c == nil {
			return xerrors.Wrap(replica.ErrResponse, "terraform show -json の plan の変更に change が無い")
		}

		// 要素の中のカンマは、つないだ後に組の区切りと見分けられない。
		action, ok := planActions[strings.Join(c.Actions, ",")]
		if !ok || slices.ContainsFunc(c.Actions, func(a string) bool { return strings.Contains(a, ",") }) {
			return xerrors.Wrap(replica.ErrResponse, "terraform show -json の plan の変更の actions を読めない")
		}

		// actions が no-op でも、移動と取り込みは差分である。
		if action == "" {
			switch {
			case moved:
				action = "move"
			case isPresent(c.Importing):
				action = "import"
			default:
				return nil
			}
		}

		fields := []publicdiag.Field{
			{Name: "kind", Value: kind},
			{Name: "address", Value: publicdiag.MaskAddress(address, func(string) bool { return false })},
			{Name: "change", Value: action},
		}

		if resource {
			attrs, err := changedAttributes(c)
			if err != nil {
				return err
			}

			fields = append(fields, publicdiag.Field{Name: "attributes", Value: strings.Join(attrs, ",")})
		}

		j.r.Line("", fields)
		shown++

		return nil
	}

	for _, rc := range plan.ResourceDrift {
		if err := emit("drift", rc.Address, false, true, rc.Change); err != nil {
			return err
		}
	}

	for _, rc := range plan.ResourceChanges {
		if err := emit("change", rc.Address, rc.PreviousAddress != "" && rc.PreviousAddress != rc.Address, true, rc.Change); err != nil {
			return err
		}
	}

	names := slices.Sorted(maps.Keys(plan.OutputChanges))
	for _, name := range names {
		if err := emit("change", "output."+name, false, false, plan.OutputChanges[name]); err != nil {
			return err
		}
	}

	if shown == 0 {
		return xerrors.Wrap(replica.ErrResponse, "plan は差分があると答えたが、保存した plan に差分が1つも無い")
	}

	return nil
}

// changedAttributes は、before と after の両方が object のとき、値が違うか、片方にだけ在るか、after で決まらない最上位の
// 属性の名前を、名前の順に返します。どちらかが object でない（作成・削除）ときは返さない。数は丸めずに比べる。
func changedAttributes(c *planChange) ([]string, error) {
	if !isObject(c.Before) || !isObject(c.After) {
		return nil, nil
	}

	before, err := decodeObject(c.Before, "before")
	if err != nil {
		return nil, err
	}

	after, err := decodeObject(c.After, "after")
	if err != nil {
		return nil, err
	}

	unknown := map[string]any{}
	if isObject(c.AfterUnknown) {
		if unknown, err = decodeObject(c.AfterUnknown, "after_unknown"); err != nil {
			return nil, err
		}
	}

	keys := map[string]bool{}
	for _, m := range []map[string]any{before, after, unknown} {
		for k := range m {
			keys[k] = true
		}
	}

	var names []string

	for k := range keys {
		b, inBefore := before[k]
		a, inAfter := after[k]

		if inBefore != inAfter || !reflect.DeepEqual(b, a) || hasTrue(unknown[k]) {
			names = append(names, k)
		}
	}

	slices.Sort(names)

	return names, nil
}

// decodeObject は、plan の変更の欄 field の object を、数を json.Number のまま読みます。
func decodeObject(raw json.RawMessage, field string) (map[string]any, error) {
	var m map[string]any

	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()

	if err := d.Decode(&m); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json の plan の "+field)
	}

	return m, nil
}

// isPresent は、plan の欄が在り null でないかを返します。
func isPresent(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)

	return len(t) > 0 && !bytes.Equal(t, []byte("null"))
}

func isObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)

	return len(t) > 0 && t[0] == '{'
}

// hasTrue は、after_unknown の値（真偽か、その入れ子の object・配列）に true が在るかを返します。
func hasTrue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		return slices.ContainsFunc(x, hasTrue)
	case map[string]any:
		for _, e := range x {
			if hasTrue(e) {
				return true
			}
		}
	}

	return false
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
