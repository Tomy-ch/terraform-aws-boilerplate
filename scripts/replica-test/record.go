package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 作業ディレクトリの中の置き場。fixture の local の state と、目的ごとの TF_DATA_DIR もここに置き、リポジトリの木へ
// 書かない（fixture へ写す lock を除く）。
const (
	recordFile = "record.json"
	stateFile  = "replica.tfstate"
)

// emptyRoleCount は、fixture が作る空の role の数（ci_role_arns の apply を除く4つの席）。
const emptyRoleCount = 4

var (
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)

	errRecord  = xerrors.New("❌ apply の記録を読めません")
	errOutputs = xerrors.New("❌ terraform output の値を読めません")
)

// record は、apply が fixture の output から書き、後の目的が読む、この run の複製の名前。
type record struct {
	Project           string   `json:"project"`
	Region            string   `json:"region"`
	StateBucket       string   `json:"state_bucket"`
	PlanOutputBucket  string   `json:"plan_output_bucket"`
	ApplyOutputBucket string   `json:"apply_output_bucket"`
	StateKeyARN       string   `json:"state_key_arn"`
	StateKeyID        string   `json:"state_key_id"`
	StateKeyAlias     string   `json:"state_key_alias"`
	OutputKeyARN      string   `json:"output_key_arn"`
	OutputKeyID       string   `json:"output_key_id"`
	OutputKeyAlias    string   `json:"output_key_alias"`
	EmptyRoleNames    []string `json:"empty_role_names"`
}

// projectName は、宣言の接頭辞に run の ID の36進と試行の1桁を続けた複製の project を返します。試行が10以上なら
// 1桁に収まらないので作らず、組んだ名前が宣言の複製の名前の形に当たらなければ、どちらも errUsage にする。
func projectName(d declaration, runID, attempt string) (string, error) {
	id, err := strconv.ParseUint(runID, 10, 64)
	if err != nil || id == 0 || len(attempt) != 1 || attempt < "1" || attempt > "9" {
		return "", xerrors.Wrap(errUsage, "-run-id は正の整数、-run-attempt は 1 から 9 です")
	}

	name := d.NamePrefix + strconv.FormatUint(id, 36) + attempt
	if !d.runPattern().MatchString(name) {
		return "", xerrors.Wrap(errUsage, "run の ID から組んだ複製の project が、宣言の複製の名前の形に当たりません")
	}

	return name, nil
}

func (rec record) buckets() []string {
	return []string{rec.StateBucket, rec.PlanOutputBucket, rec.ApplyOutputBucket}
}

// keyIDs は、この run が作った鍵（state の鍵と出力の鍵）の ID を返します。
func (rec record) keyIDs() []string {
	return []string{rec.StateKeyID, rec.OutputKeyID}
}

func (rec record) aliases() []string {
	return []string{rec.StateKeyAlias, rec.OutputKeyAlias}
}

// invalid は、記録が run の複製の名前の形に当たらない理由を返します。当たれば空文字を返す。出力の鍵の欄を持たない
// 記録も当たらないとする。記録は同じ run の apply が書き、後の目的が読むので、欄の欠けた記録は別の版の driver が
// 書いたか壊れたものであり、鍵を1本と読み替えず、読めない記録（判定できない）にする。
func (rec record) invalid(run string) string {
	for i, kind := range []string{"tfstate", "tfplan", "tfapply"} {
		b := rec.buckets()[i]
		if !strings.HasPrefix(b, run+"-sandbox-"+kind+"-") || !strings.HasSuffix(b, "-"+rec.Region+"-an") || len(b) > 63 {
			return kind + " の Bucket"
		}
	}

	switch {
	case rec.Project != run:
		return "project"
	case !publicdiag.IsRegion(rec.Region):
		return "region"
	case !keyIDPattern.MatchString(rec.StateKeyID):
		return "state_key_id"
	case !rec.keyARN(rec.StateKeyARN, rec.StateKeyID):
		return "state_key_arn"
	case rec.StateKeyAlias != "alias/"+run+"-sandbox-tfstate":
		return "state_key_alias"
	case !keyIDPattern.MatchString(rec.OutputKeyID) || rec.OutputKeyID == rec.StateKeyID:
		return "output_key_id"
	case !rec.keyARN(rec.OutputKeyARN, rec.OutputKeyID):
		return "output_key_arn"
	case rec.OutputKeyAlias != "alias/"+run+"-sandbox-tfoutput":
		return "output_key_alias"
	case len(rec.EmptyRoleNames) != emptyRoleCount || !slices.IsSorted(rec.EmptyRoleNames) || len(slices.Compact(slices.Clone(rec.EmptyRoleNames))) != emptyRoleCount:
		return "empty_role_names"
	}

	for _, n := range rec.EmptyRoleNames {
		if !strings.HasPrefix(n, run+"-sandbox-ci-") {
			return "empty_role_names"
		}
	}

	return ""
}

// keyARN は、arn が記録の region の id の鍵の ARN の形に当たるかを返します。
func (rec record) keyARN(arn, id string) bool {
	a := strings.Split(arn, ":")

	return len(a) == 6 && a[0] == "arn" && a[2] == "kms" && a[3] == rec.Region && accountPattern.MatchString(a[4]) && a[5] == "key/"+id
}

// readRecord は、作業ディレクトリの記録を読みます。記録が無ければ false を返す。読めないか、知らない欄・2つ目の値が
// あるか、run の複製の名前の形に当たらなければ errRecord にする。
func readRecord(readFile func(string) ([]byte, error), work, run string) (record, bool, error) {
	path := filepath.Join(work, recordFile)

	raw, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, false, nil
	}

	if err != nil {
		return record{}, false, errRecord
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var rec record
	if err := dec.Decode(&rec); err != nil {
		return record{}, false, errRecord
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return record{}, false, xerrors.Wrap(errRecord, "値が2つ以上あります")
	}

	if reason := rec.invalid(run); reason != "" {
		return record{}, false, xerrors.Wrap(errRecord, reason)
	}

	return rec, true, nil
}

// recordFromOutputs は、fixture の `terraform output -json` の応答から記録を組みます。欄の欠けと型の違いと、run の
// 複製の名前の形に当たらない値は errOutputs にする。
func recordFromOutputs(raw []byte, run string) (record, error) {
	var outputs map[string]struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &outputs); err != nil {
		return record{}, errOutputs
	}

	str := func(name string) (string, bool) {
		var s string

		return s, json.Unmarshal(outputs[name].Value, &s) == nil && s != ""
	}

	rec := record{Project: run}

	for name, p := range map[string]*string{
		"region": &rec.Region, "state_bucket_name": &rec.StateBucket, "plan_output_bucket_name": &rec.PlanOutputBucket,
		"apply_output_bucket_name": &rec.ApplyOutputBucket, "state_key_arn": &rec.StateKeyARN, "state_key_id": &rec.StateKeyID,
		"state_key_alias_name": &rec.StateKeyAlias, "output_key_arn": &rec.OutputKeyARN, "output_key_id": &rec.OutputKeyID,
		"output_key_alias_name": &rec.OutputKeyAlias,
	} {
		v, ok := str(name)
		if !ok {
			return record{}, xerrors.Wrap(errOutputs, name)
		}

		*p = v
	}

	var roles map[string]string
	if err := json.Unmarshal(outputs["empty_role_names"].Value, &roles); err != nil {
		return record{}, xerrors.Wrap(errOutputs, "empty_role_names")
	}

	for _, n := range roles {
		rec.EmptyRoleNames = append(rec.EmptyRoleNames, n)
	}

	slices.Sort(rec.EmptyRoleNames)

	if reason := rec.invalid(run); reason != "" {
		return record{}, xerrors.Wrap(errOutputs, reason)
	}

	return rec, nil
}
