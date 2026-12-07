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
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 作業ディレクトリの中の置き場。fixture の local の state と、目的ごとの TF_DATA_DIR もここに置き、リポジトリの木へ
// 書かない（fixture へ写す lock を除く）。
const (
	recordFile = "record.json"
	stateFile  = "replica.tfstate"
)

var (
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)

	errRecord  = xerrors.New("❌ apply の記録を読めません")
	errOutputs = xerrors.New("❌ terraform output の値を読めません")
)

// record は、apply が fixture の output から書き、後の目的が読む、この run の複製の名前。
type record struct {
	Project string `json:"project"`
	Region  string `json:"region"`
	// Resources は、種類ごとの識別子。名前で見分ける種類は宣言の names の順の名前、鍵は宣言の keys の順の ARN。
	Resources map[string][]string `json:"resources"`
	// Outputs は、宣言が1つの資源に結んだ fixture の output の値。検証の中身（probe）が名前で読む。
	Outputs map[string]string `json:"outputs"`
}

// projectName は、宣言の接頭辞に run の ID の36進と試行の1桁を続けた複製の project を返します。試行が10以上なら
// 1桁に収まらないので作らず、組んだ名前が宣言の複製の名前の形に当たらなければ、どちらも errUsage にする。
func projectName(d declaration, runID, attempt string) (string, error) {
	id, err := strconv.ParseUint(runID, 10, 64)
	if err != nil || id == 0 || len(attempt) != 1 || attempt < "1" || attempt > "9" {
		return "", xerrors.Wrap(errUsage, "-run-id は正の整数、-run-attempt は 1 から 9 です")
	}

	name := d.NamePrefix + strconv.FormatUint(id, 36) + attempt
	if !d.RunPattern().MatchString(name) {
		return "", xerrors.Wrap(errUsage, "run の ID から組んだ複製の project が、宣言の複製の名前の形に当たりません")
	}

	return name, nil
}

func (rec record) buckets() []string {
	return rec.Resources["s3-bucket"]
}

// keyIDs は、この run が作った鍵の ID を、宣言の keys の順で返します。
func (rec record) keyIDs() []string {
	ids := make([]string, 0, len(rec.Resources[keyKind]))

	for _, arn := range rec.Resources[keyKind] {
		_, id, _ := strings.Cut(arn, ":key/")
		ids = append(ids, id)
	}

	return ids
}

// count は、記録した資源の数を返します。
func (rec record) count() int {
	n := 0
	for _, ids := range rec.Resources {
		n += len(ids)
	}

	return n
}

// invalid は、記録が、宣言 d の run の複製の名前の形に当たらない理由を返します。当たれば空文字を返す。種類の集合は宣言と
// ちょうど同じで、名前は宣言の names の1つずつに、その順で、この run の形で当たる（state の output が plan の Bucket を
// 指す記録を受けない）。記録は同じ run の apply が書き、後の目的が読むので、形の違う記録は別の版の driver が書いたか
// 壊れたものであり、読み替えずに、読めない記録（判定できない）にする。
func (rec record) invalid(run string, d declaration) string {
	switch {
	case rec.Project != run:
		return "project"
	case !publicdiag.IsRegion(rec.Region):
		return "region"
	case len(rec.Resources) != len(d.Kinds) || rec.Outputs == nil:
		return "resources"
	}

	outputs := 0

	for _, kind := range declaredKinds(d) {
		k, _ := replica.LookupKind(kind)
		kd := d.Kinds[kind]
		ids := rec.Resources[kind]

		if len(ids) != d.Count(kind) {
			return kind
		}

		for i, n := range kd.Names {
			if !k.Form(regexp.QuoteMeta(run), []string{n.Name}, rec.Region).MatchString(ids[i]) || (kind == "s3-bucket" && len(ids[i]) > 63) {
				return kind + " の " + n.Name
			}

			if n.Output != "" {
				if rec.Outputs[n.Output] != ids[i] {
					return n.Output
				}

				outputs++
			}
		}

		seen := map[string]bool{}

		for i, key := range kd.Keys {
			id := rec.Outputs[key.IDOutput]
			if !keyIDPattern.MatchString(id) || seen[id] {
				return key.IDOutput
			}

			if rec.Outputs[key.ARNOutput] != ids[i] || !rec.keyARN(ids[i], id) {
				return key.ARNOutput
			}

			seen[id] = true
			outputs += 2
		}
	}

	if outputs != len(rec.Outputs) {
		return "outputs"
	}

	return ""
}

// keyARN は、arn が記録の region の id の鍵の ARN の形に当たるかを返します。
func (rec record) keyARN(arn, id string) bool {
	a := strings.Split(arn, ":")

	return len(a) == 6 && a[0] == "arn" && a[2] == "kms" && a[3] == rec.Region && accountPattern.MatchString(a[4]) && a[5] == "key/"+id
}

// readRecord は、作業ディレクトリの記録を読みます。記録が無ければ false を返す。読めないか、知らない欄・2つ目の値が
// あるか、宣言 d の run の複製の名前の形に当たらなければ errRecord にする。
func readRecord(readFile func(string) ([]byte, error), work, run string, d declaration) (record, bool, error) {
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

	if reason := rec.invalid(run, d); reason != "" {
		return record{}, false, xerrors.Wrap(errRecord, reason)
	}

	return rec, true, nil
}

// recordFromOutputs は、fixture の `terraform output -json` の応答から、宣言 d が名指す output を読んで記録を組みます。
// output の欠けと型の違いと、宣言の名前にこの run の形で当たらない値は errOutputs にする。names_output の output は、
// 文字列の list か、値が文字列の map で、その値が宣言の names の1つずつに、ちょうど1つずつ当たらなければならない。
func recordFromOutputs(raw []byte, run string, d declaration) (record, error) {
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

	rec := record{Project: run, Resources: map[string][]string{}, Outputs: map[string]string{}}

	var ok bool
	if rec.Region, ok = str("region"); !ok {
		return record{}, xerrors.Wrap(errOutputs, "region")
	}

	for _, kind := range declaredKinds(d) {
		k, _ := replica.LookupKind(kind)
		kd := d.Kinds[kind]
		rec.Resources[kind] = []string{}

		var listed []string

		if kd.NamesOutput != "" {
			if listed, ok = stringValues(outputs[kd.NamesOutput].Value); !ok || len(listed) != len(kd.Names) {
				return record{}, xerrors.Wrap(errOutputs, kd.NamesOutput)
			}
		}

		for _, n := range kd.Names {
			if n.Output != "" {
				v, ok := str(n.Output)
				if !ok {
					return record{}, xerrors.Wrap(errOutputs, n.Output)
				}

				rec.Outputs[n.Output] = v
				rec.Resources[kind] = append(rec.Resources[kind], v)

				continue
			}

			form := k.Form(regexp.QuoteMeta(run), []string{n.Name}, rec.Region)

			i := slices.IndexFunc(listed, form.MatchString)
			if i < 0 {
				return record{}, xerrors.Wrap(errOutputs, kd.NamesOutput)
			}

			rec.Resources[kind] = append(rec.Resources[kind], listed[i])
		}

		for _, key := range kd.Keys {
			for _, name := range []string{key.ARNOutput, key.IDOutput} {
				v, ok := str(name)
				if !ok {
					return record{}, xerrors.Wrap(errOutputs, name)
				}

				rec.Outputs[name] = v
			}

			rec.Resources[kind] = append(rec.Resources[kind], rec.Outputs[key.ARNOutput])
		}
	}

	if reason := rec.invalid(run, d); reason != "" {
		return record{}, xerrors.Wrap(errOutputs, reason)
	}

	return rec, nil
}

// stringValues は、文字列の list か、値が文字列の map の JSON から、空でない文字列の値を返します。どちらでもないか、
// 空の文字列を含めば false を返す。
func stringValues(raw json.RawMessage) ([]string, bool) {
	var list []string

	if json.Unmarshal(raw, &list) != nil {
		var m map[string]string
		if json.Unmarshal(raw, &m) != nil || m == nil {
			return nil, false
		}

		for _, v := range m {
			list = append(list, v)
		}
	}

	if list == nil || slices.Contains(list, "") {
		return nil, false
	}

	slices.Sort(list)

	return list, true
}
