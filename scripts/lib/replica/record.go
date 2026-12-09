package replica

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// RecordFile は、apply が書く記録の、作業ディレクトリからの相対の名前。
const RecordFile = "record.json"

// ObservedFile は、正の対照（present）が通ったときに書く、所属で見分ける種類（ByMembership）の見えた ID の一覧の、作業
// ディレクトリからの相対の名前。非公開（所有者だけが読み書きできる）で、残存の照合（residue）が ID を名指すために読む。
const ObservedFile = "observed.json"

// keyKind は、鍵（ByKey）の種類の公開の語。記録は、この種類にだけ ARN を持ち、ID を outputs に持つ。
const keyKind = "kms-key"

var (
	// ErrRecord は、apply の記録を読めないか、宣言の run の複製の名前の形に当たらないことを表します。
	ErrRecord = xerrors.New("❌ apply の記録を読めません")
	// ErrOutputs は、fixture の output が欠けるか、宣言の名前に当たらないことを表します。
	ErrOutputs = xerrors.New("❌ terraform output の値を読めません")
)

// Record は、apply が fixture の output から書き、後の目的が読む、この run の複製の名前。
type Record struct {
	Project string `json:"project"`
	Region  string `json:"region"`
	// Resources は、種類ごとの識別子。名前で見分ける種類は宣言の names の順の名前、鍵は宣言の keys の順の ARN、記録の ID で
	// 見分ける種類は宣言の id_outputs の順の ID。所属で見分ける種類は空の配列。
	Resources map[string][]string `json:"resources"`
	// Outputs は、宣言が1つの資源に結んだ fixture の output の値。検証の中身（probe）が名前で読む。
	Outputs map[string]string `json:"outputs"`
}

// Buckets は、この run の Bucket の名前を、宣言の names の順で返します。
func (rec Record) Buckets() []string {
	return rec.Resources["s3-bucket"]
}

// KeyIDs は、この run が作った鍵の ID を、宣言の keys の順で返します。
func (rec Record) KeyIDs() []string {
	ids := make([]string, 0, len(rec.Resources[keyKind]))

	for _, arn := range rec.Resources[keyKind] {
		_, id, _ := strings.Cut(arn, ":key/")
		ids = append(ids, id)
	}

	return ids
}

// IDs は、記録の ID で見分ける種類 kind の、この run の資源の ID を、宣言の id_outputs の順で返します。
func (rec Record) IDs(kind string) []string {
	return rec.Resources[kind]
}

// Count は、記録した資源の数を返します。
func (rec Record) Count() int {
	n := 0
	for _, ids := range rec.Resources {
		n += len(ids)
	}

	return n
}

// invalid は、記録が、宣言 d の run の複製の名前の形に当たらない理由を返します。当たれば空文字を返す。種類の集合は宣言と
// ちょうど同じで（宣言した種類ごとに key が在り、値は null でない配列）、名前は宣言の names の1つずつに、その順で、この run の
// 形で当たる（state の output が plan の Bucket を指す記録を受けない）。記録の ID で見分ける種類の ID は、種類の ID の形に
// 当たり、種類の中で重ならず、宣言の id_outputs の output の値と同じ。記録は同じ run の apply が書き、後の目的が読むので、形の違う記録は別の版の driver が書いたか
// 壊れたものであり、読み替えずに、読めない記録（判定できない）にする。
func (rec Record) invalid(run string, d Declaration) string {
	switch {
	case rec.Project != run:
		return "project"
	case !publicdiag.IsRegion(rec.Region):
		return "region"
	case len(rec.Resources) != len(d.Kinds) || rec.Outputs == nil:
		return "resources"
	}

	outputs := 0

	for _, kind := range d.DeclaredKinds() {
		k, _ := LookupKind(kind)
		kd := d.Kinds[kind]
		ids, ok := rec.Resources[kind]
		if !ok || ids == nil || len(ids) != d.Recorded(kind) {
			return kind
		}

		for i, n := range kd.Names {
			if !k.Form(regexp.QuoteMeta(run), []string{n.Name}, place(n.Region, rec.Region)).MatchString(ids[i]) || (kind == "s3-bucket" && len(ids[i]) > 63) {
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

		if k.Identity == ByTaggedID {
			for i, name := range kd.IDOutputs {
				if !k.IDPattern().MatchString(ids[i]) || seen[ids[i]] || rec.Outputs[name] != ids[i] {
					return name
				}

				seen[ids[i]] = true
				outputs++
			}
		}

		if k.Identity != ByKey {
			continue
		}

		for i, key := range kd.Keys {
			id := rec.Outputs[key.IDOutput]
			if !KeyIDPattern.MatchString(id) || seen[id] {
				return key.IDOutput
			}

			if rec.Outputs[key.ARNOutput] != ids[i] || !keyARN(ids[i], id, place(key.Region, rec.Region)) {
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

// keyARN は、arn が region の id の鍵の ARN の形に当たるかを返します。
func keyARN(arn, id, region string) bool {
	a := strings.Split(arn, ":")

	return len(a) == 6 && a[0] == "arn" && a[2] == "kms" && a[3] == region && AccountPattern.MatchString(a[4]) && a[5] == "key/"+id
}

// At は、宣言 d の置き場 at に落ちる資源だけを持つ記録を返します（Declaration.At と同じ分け方。run の region は記録の Region）。
// 記録は d に照らして読んだもの（ReadRecord）を渡す。Outputs は分けない。
func (rec Record) At(d Declaration, at string) Record {
	view := Record{Project: rec.Project, Region: at, Resources: map[string][]string{}, Outputs: rec.Outputs}
	here := d.At(at, rec.Region)

	for kind := range here.Kinds {
		kd := d.Kinds[kind]

		// 種類ごと1つの置き場に落ちる種類（置き場の決まった種類と、ID で見分ける種類）は、要素で分けない。
		if k, _ := LookupKind(kind); k.Place != "" || len(kd.Names)+len(kd.Keys) == 0 {
			view.Resources[kind] = append([]string{}, rec.Resources[kind]...)

			continue
		}

		view.Resources[kind] = []string{}

		for i, n := range kd.Names {
			if place(n.Region, rec.Region) == at {
				view.Resources[kind] = append(view.Resources[kind], rec.Resources[kind][i])
			}
		}

		for i, key := range kd.Keys {
			if place(key.Region, rec.Region) == at {
				view.Resources[kind] = append(view.Resources[kind], rec.Resources[kind][i])
			}
		}
	}

	return view
}

// ReadRecord は、作業ディレクトリの記録を読みます。記録が無ければ false を返す。読めないか、知らない欄・2つ目の値が
// あるか、宣言 d の run の複製の名前の形に当たらなければ ErrRecord にする。
func ReadRecord(readFile func(string) ([]byte, error), work, run string, d Declaration) (Record, bool, error) {
	path := filepath.Join(work, RecordFile)

	raw, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, false, nil
	}

	if err != nil {
		return Record{}, false, ErrRecord
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return Record{}, false, ErrRecord
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Record{}, false, xerrors.Wrap(ErrRecord, "値が2つ以上あります")
	}

	if DuplicateKey(raw) {
		return Record{}, false, xerrors.Wrap(ErrRecord, "同じ object に、同じ key が2回在ります")
	}

	if reason := rec.invalid(run, d); reason != "" {
		return Record{}, false, xerrors.Wrap(ErrRecord, reason)
	}

	return rec, true, nil
}

// RecordFromOutputs は、fixture の `terraform output -json` の応答から、宣言 d が名指す output を読んで記録を組みます。
// output の欠けと型の違いと、宣言の名前にこの run の形で当たらない値は ErrOutputs にする。names_output の output は、
// 値が文字列の map で、その値が宣言の names の1つずつに、ちょうど1つずつ当たらなければならない。
func RecordFromOutputs(raw []byte, run string, d Declaration) (Record, error) {
	var outputs map[string]struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &outputs); err != nil {
		return Record{}, ErrOutputs
	}

	str := func(name string) (string, bool) {
		var s string

		return s, json.Unmarshal(outputs[name].Value, &s) == nil && s != ""
	}

	rec := Record{Project: run, Resources: map[string][]string{}, Outputs: map[string]string{}}

	var ok bool
	if rec.Region, ok = str("region"); !ok {
		return Record{}, xerrors.Wrap(ErrOutputs, "region")
	}

	for _, kind := range d.DeclaredKinds() {
		k, _ := LookupKind(kind)
		kd := d.Kinds[kind]
		rec.Resources[kind] = []string{}

		var listed []string

		if kd.NamesOutput != "" {
			if listed, ok = stringValues(outputs[kd.NamesOutput].Value); !ok || len(listed) != len(kd.Names) {
				return Record{}, xerrors.Wrap(ErrOutputs, kd.NamesOutput)
			}
		}

		for _, n := range kd.Names {
			if n.Output != "" {
				v, ok := str(n.Output)
				if !ok {
					return Record{}, xerrors.Wrap(ErrOutputs, n.Output)
				}

				rec.Outputs[n.Output] = v
				rec.Resources[kind] = append(rec.Resources[kind], v)

				continue
			}

			form := k.Form(regexp.QuoteMeta(run), []string{n.Name}, place(n.Region, rec.Region))

			i := slices.IndexFunc(listed, form.MatchString)
			if i < 0 {
				return Record{}, xerrors.Wrap(ErrOutputs, kd.NamesOutput)
			}

			rec.Resources[kind] = append(rec.Resources[kind], listed[i])
		}

		if k.Identity == ByTaggedID {
			for _, name := range kd.IDOutputs {
				v, ok := str(name)
				if !ok {
					return Record{}, xerrors.Wrap(ErrOutputs, name)
				}

				rec.Outputs[name] = v
				rec.Resources[kind] = append(rec.Resources[kind], v)
			}
		}

		if k.Identity != ByKey {
			continue
		}

		for _, key := range kd.Keys {
			for _, name := range []string{key.ARNOutput, key.IDOutput} {
				v, ok := str(name)
				if !ok {
					return Record{}, xerrors.Wrap(ErrOutputs, name)
				}

				rec.Outputs[name] = v
			}

			rec.Resources[kind] = append(rec.Resources[kind], rec.Outputs[key.ARNOutput])
		}
	}

	if reason := rec.invalid(run, d); reason != "" {
		return Record{}, xerrors.Wrap(ErrOutputs, reason)
	}

	return rec, nil
}

// stringValues は、値が文字列の map の JSON から、空でない文字列の値を、並べて返します。map でないか、空の文字列を含めば
// false を返す。
func stringValues(raw json.RawMessage) ([]string, bool) {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}

	list := make([]string, 0, len(m))
	for _, v := range m {
		list = append(list, v)
	}

	if slices.Contains(list, "") {
		return nil, false
	}

	slices.Sort(list)

	return list, true
}
