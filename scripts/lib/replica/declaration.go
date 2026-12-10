package replica

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 検証の段の名前。
const (
	StepApply           = "apply"
	StepPresent         = "present"
	StepDrift           = "drift"
	StepDestroyNotEmpty = "destroy-not-empty"
	StepEmptyVersions   = "empty-versions"
	StepDestroyClean    = "destroy-clean"
	StepResidue         = "residue"
)

// 宣言の fixture_vars に書ける、fixture の入力の variable の名前。値は検証の role の ARN から driver が組む。
const (
	FixtureVarIntegrationRoleARN     = "integration_role_arn"
	FixtureVarPermissionsBoundaryARN = "permissions_boundary_arn"
)

var fixtureVarNames = []string{FixtureVarIntegrationRoleARN, FixtureVarPermissionsBoundaryARN}

// FixtureVarNames は、宣言の fixture_vars に書ける名前を、driver が -var を並べる順で返します。
func FixtureVarNames() []string {
	return slices.Clone(fixtureVarNames)
}

var (
	usecasePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	prefixPattern  = regexp.MustCompile(`^[a-z]{2,8}$`)
	namePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9/-]*$`)
	outputPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	probePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	accountPattern = regexp.MustCompile(`[0-9]{12}`)

	commonSteps = []string{StepApply, StepPresent, StepDrift, StepDestroyNotEmpty, StepEmptyVersions, StepDestroyClean, StepResidue}

	// ErrDeclaration は、期待残存の宣言が読めないか、形と範囲に当たらないことを表します。
	ErrDeclaration = xerrors.New("❌ 期待残存の宣言を読めません")
)

// ValidUsecase は、name が宣言の usecase の名前の形かを返します。
func ValidUsecase(name string) bool {
	return usecasePattern.MatchString(name)
}

// CommonSteps は、検証の driver が名前を持つ段（apply・present・drift・destroy の2つ・empty-versions・residue）を返します。destroy が
// clean だけの宣言は、このうち版を消す2つを持たない（Declaration.Steps）。
func CommonSteps() []string {
	return slices.Clone(commonSteps)
}

// Declaration は、1つの usecase の複製の期待残存の宣言（ADR-0401 決定16 の識別子・状態・期限）です。
type Declaration struct {
	Usecase          string `json:"usecase"`
	NamePrefix       string `json:"name_prefix"`
	ProjectMaxLength int    `json:"project_max_length"`
	// FixtureVars は、fixture が project のほかに受ける variable の名前（FixtureVarNames の部分集合）。欄は省けず、
	// 受けない usecase は空の配列を書く。nil は、欄の欠けか null を表す（空の配列と混ぜない）。
	FixtureVars []string `json:"fixture_vars"`
	// Kinds は、fixture が作る資源の種類。宣言した種類は、正の対照・残存の照合・掃除の照合のすべてが数える。
	Kinds   map[string]KindDecl `json:"kinds"`
	Residue []Residue           `json:"residue"`
	// Probes は、この usecase の検証の段。verdict が行を出す順に書く。
	Probes []string `json:"probes"`
	// PreProbes は、apply の前に走る検証の段（作る前の確かめ）。どれかが 0 で終わらなければ、検証の入口は apply から後を
	// 起動しない。持たない usecase は欄を書かない。
	PreProbes []string `json:"pre_probes,omitempty"`
	// PostProbes は、最後の destroy と residue の間に走る検証の段。持たない usecase は欄を書かない。
	PostProbes []string `json:"post_probes,omitempty"`
	// Destroy は、destroy の段。版の残る Bucket を持つ usecase は3段、ほかは clean だけ。
	Destroy []string `json:"destroy"`
}

// KindDecl は、1つの種類の宣言です。名前で見分ける種類（ByName）は Names、鍵（ByKey）は Keys、記録の ID と tag で見分ける
// 種類（ByTaggedID）は IDOutputs、所属と数で見分ける種類（ByMembership）は Count を持つ。宣言の file では、種類が持たない欄は
// key ごと書けない（空の配列・0・null でも）。
type KindDecl struct {
	Names []Name `json:"names,omitempty"`
	// NamesOutput は、Names の全部を1つの値（値が文字列の map）で返す fixture の output の名前。
	// これを書いたときは、Names の要素は output を持たない。
	NamesOutput string       `json:"names_output,omitempty"`
	Keys        []KeyOutputs `json:"keys,omitempty"`
	// IDOutputs は、1つずつの資源の ID を返す fixture の output の名前。
	IDOutputs []string `json:"id_outputs,omitempty"`
	Count     int      `json:"count,omitempty"`
	Delete    string   `json:"delete"`
}

// kindFields は、見分け方ごとの、宣言の種類に書ける欄（delete のほか）。required は省けない。
var kindFields = map[Identity]struct{ required, optional []string }{
	ByName:       {required: []string{"names"}, optional: []string{"names_output"}},
	ByKey:        {required: []string{"keys"}},
	ByTaggedID:   {required: []string{"id_outputs"}},
	ByMembership: {required: []string{"count"}},
	ByParent:     {required: []string{"count"}},
}

// Name は、複製の名前の `<複製の project>-` の後ろ（env の語も含む。Kind.Token の種類だけが、AccountRegionToken を1つ持てる）と、その1つの資源の名前を
// 返す fixture の output の名前です。
type Name struct {
	Name   string `json:"name"`
	Output string `json:"output,omitempty"`
	// Region は、この資源を run の region のほかに置くときの、その region（ExtraRegion だけ）。Kind.PerRegion の種類だけが書ける。
	Region string `json:"region,omitempty"`
}

// KeyOutputs は、1本の鍵の ARN と ID を返す fixture の output の名前です。
type KeyOutputs struct {
	ARNOutput string `json:"arn_output"`
	IDOutput  string `json:"id_output"`
	// Region は、Name.Region と同じ。
	Region string `json:"region,omitempty"`
}

// place は、要素の region（書いていなければ run の region）を返します。
func place(region, run string) string {
	if region != "" {
		return region
	}

	return run
}

// Residue は、destroy の後に残ってよい資源の状態と、削除の予定日の窓です。
type Residue struct {
	Kind              string `json:"kind"`
	State             string `json:"state"`
	DeletionAfterDays int    `json:"deletion_after_days"`
	ToleranceHours    int    `json:"tolerance_hours"`
}

// ReadDeclaration は、path の宣言を読みます。知らない欄、2つ目の値、どの object でも同じ key の重なり（DuplicateKey）、欠けた欄と
// 範囲の外の値を ErrDeclaration にする。
func ReadDeclaration(readFile func(string) ([]byte, error), path string) (Declaration, error) {
	raw, err := readFile(path)
	if err != nil {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var d Declaration
	if err := dec.Decode(&d); err != nil {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path)
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": 値が2つ以上あります")
	}

	if DuplicateKey(raw) {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": 同じ object に、同じ key が2回在ります")
	}

	// 構造体は、要素の region の空文字・null を、欄を省いた要素（run の region）と同じに読む。先に、file の字面で見る。
	if reason := invalidElementRegions(raw); reason != "" {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": "+reason)
	}

	if reason := d.invalid(); reason != "" {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": "+reason)
	}

	if reason := invalidKindKeys(raw); reason != "" {
		return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": "+reason)
	}

	for name, steps := range map[string][]string{"pre_probes": d.PreProbes, "post_probes": d.PostProbes} {
		if emptySteps(raw, name, steps) {
			return Declaration{}, xerrors.Wrap(ErrDeclaration, path+": "+name+"（持たない usecase は欄を書かない）")
		}
	}

	return d, nil
}

// emptySteps は、宣言の file raw が欄 name を持つのに、読めた段 steps が0件か（空の配列か null）を返します。欄の名前は、
// encoding/json の構造体への読み取りと同じく、大文字小文字を畳んで比べる。
func emptySteps(raw []byte, name string, steps []string) bool {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return true
	}

	written := false

	for k := range keys {
		written = written || strings.EqualFold(k, name)
	}

	return written && len(steps) == 0
}

// DuplicateKey は、JSON の値 raw のどこかの object が、同じ key を2回持つかを返します。encoding/json の構造体と map への
// 読み取りは、重なった key の後の値を黙って採り、構造体の欄は大文字小文字を区別せずに当てるので、token を順に読み、key は
// 大文字小文字を畳んで比べる。構文を確かめた、1つの JSON の値に使う —— 読めない所に当たれば、そこまでに見た重なりだけを返す
// （その手前に重なりが在れば true、無ければ false）。
func DuplicateKey(raw []byte) bool {
	return duplicateKey(raw, true)
}

// DuplicateKeyExact は、DuplicateKey と同じ走査で、key を大文字小文字を畳まずに比べます。key の字面をそのまま持つ値（map と
// any）へ読む JSON に使う —— AWS の応答の tag の map は、大文字小文字だけが違う key を持てる。
func DuplicateKeyExact(raw []byte) bool {
	return duplicateKey(raw, false)
}

func duplicateKey(raw []byte, fold bool) bool {
	type frame struct {
		keys    map[string]bool // 配列は nil
		wantKey bool
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	// 数は読み替えない（float64 に収まらない数の手前で走査が止まり、その後ろの重なりを見落とす）。
	dec.UseNumber()

	var stack []frame

	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}

		top := len(stack) - 1

		if top >= 0 && stack[top].keys != nil && stack[top].wantKey {
			name, ok := tok.(string)
			if !ok {
				stack = stack[:top]

				continue
			}

			if fold {
				name = strings.ToLower(strings.ToUpper(name))
			}

			if stack[top].keys[name] {
				return true
			}

			stack[top].keys[name], stack[top].wantKey = true, false

			continue
		}

		if top >= 0 && stack[top].keys != nil {
			stack[top].wantKey = true
		}

		switch tok {
		case json.Delim('{'):
			stack = append(stack, frame{keys: map[string]bool{}, wantKey: true})
		case json.Delim('['):
			stack = append(stack, frame{})
		case json.Delim(']'):
			stack = stack[:top]
		}
	}
}

// invalidKindKeys は、宣言の file の kinds の種類ごとに、書いた key の集合が、その種類の見分け方の欄（kindFields と delete）に
// 当たらない理由を返します。値ではなく key の有無で見る —— 種類が持たない欄は、空の配列・0・null でも書けず、どの欄の null も
// 受けない（省略と空を混ぜない）。当たれば空文字を返す。
func invalidKindKeys(raw []byte) string {
	var shape struct {
		Kinds map[string]map[string]json.RawMessage `json:"kinds"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return "kinds"
	}

	for _, name := range slices.Sorted(maps.Keys(shape.Kinds)) {
		k, _ := LookupKind(name)
		fields := kindFields[k.Identity]

		for _, key := range slices.Sorted(maps.Keys(shape.Kinds[name])) {
			if key != "delete" && !slices.Contains(fields.required, key) && !slices.Contains(fields.optional, key) {
				return "kinds の " + name + " に、この種類が持たない欄 " + key + " が在ります（空でも書けません）"
			}

			if string(bytes.TrimSpace(shape.Kinds[name][key])) == "null" {
				return "kinds の " + name + " の " + key + " が null です"
			}

			// 構造体は、空文字の names_output を、欄を省いた種類と同じに読む（names の output や region との同居の検査を抜ける）。
			if key == "names_output" && string(bytes.TrimSpace(shape.Kinds[name][key])) == `""` {
				return "kinds の " + name + " の names_output が空です"
			}
		}

		for _, key := range fields.required {
			if _, ok := shape.Kinds[name][key]; !ok {
				return "kinds の " + name + " に " + key + " がありません"
			}
		}
	}

	return ""
}

// invalidElementRegions は、宣言の file の kinds の、names と keys の要素の region の欄が、ExtraRegion の文字列でない理由を返します
// （validElementRegions）。当たれば空文字を返す。
func invalidElementRegions(raw []byte) string {
	var shape struct {
		Kinds map[string]map[string]json.RawMessage `json:"kinds"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return "kinds"
	}

	for _, name := range slices.Sorted(maps.Keys(shape.Kinds)) {
		for _, list := range []string{"names", "keys"} {
			if !validElementRegions(shape.Kinds[name][list]) {
				return "kinds の " + name + " の " + list + " の region は、" + ExtraRegion + " だけを書けます（run の region に置く要素は、欄ごと省きます）"
			}
		}
	}

	return ""
}

// validElementRegions は、宣言の file の names か keys の値 raw の要素が、region の欄を持つなら、その値が ExtraRegion の文字列で
// あるかを返します。key の有無で見る（空文字・null・数は、欄を省いた要素と混ぜない）。key は、構造体への読み取りと同じく
// 大文字小文字を区別しない。raw が空（種類がその欄を持たない）なら true。
func validElementRegions(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}

	var elements []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &elements); err != nil {
		return false
	}

	for _, e := range elements {
		for key, value := range e {
			if !strings.EqualFold(key, "region") {
				continue
			}

			var region any
			if err := json.Unmarshal(value, &region); err != nil || region != ExtraRegion {
				return false
			}
		}
	}

	return true
}

// invalid は、宣言の欄が形と範囲に当たらない理由を返します。当たれば空文字を返す。
func (d Declaration) invalid() string {
	switch {
	case !usecasePattern.MatchString(d.Usecase):
		return "usecase"
	case !prefixPattern.MatchString(d.NamePrefix):
		return "name_prefix"
	case d.ProjectMaxLength < len(d.NamePrefix)+2 || d.ProjectMaxLength > 64:
		return "project_max_length は、接頭辞の長さ + 2 から 64"
	case len(d.Kinds) == 0:
		return "kinds が空です（正の対照が何も見ません）"
	}

	if reason := d.invalidFixtureVars(); reason != "" {
		return reason
	}

	outputs := []string{"region"}

	for _, name := range slices.Sorted(maps.Keys(d.Kinds)) {
		k, ok := LookupKind(name)
		if !ok {
			return "kinds に、種類の表に無い種類が在ります"
		}

		kd := d.Kinds[name]
		if !slices.Contains(k.Deletes, kd.Delete) {
			return "kinds の " + name + " の delete"
		}

		used, reason := kd.invalid(k)
		if reason != "" {
			return "kinds の " + name + " の " + reason
		}

		outputs = append(outputs, used...)
	}

	if duplicated(outputs) {
		return "kinds の output の名前が重なっています"
	}

	// alias の所有の根拠は、参照先が複製の鍵であること。鍵を宣言しなければ、どの alias も根拠を持てない。
	if _, alias := d.Kinds["kms-alias"]; alias {
		if _, key := d.Kinds["kms-key"]; !key {
			return "kinds の kms-alias は、kms-key の宣言が要ります"
		}
	}

	// 所属で列挙する種類は、記録の VPC の ID を所属の入力にする。
	for _, name := range slices.Sorted(maps.Keys(d.Kinds)) {
		if k, _ := LookupKind(name); k.Member {
			if _, vpc := d.Kinds[vpcKind]; !vpc {
				return "kinds の " + name + " は、" + vpcKind + " の宣言が要ります"
			}
		}
	}

	// 親の名前で見分ける種類は、宣言の親の名前の形を、見分ける入力にする。
	for _, name := range slices.Sorted(maps.Keys(d.Kinds)) {
		if k, _ := LookupKind(name); k.Parent != "" {
			if _, parent := d.Kinds[k.Parent]; !parent {
				return "kinds の " + name + " は、" + k.Parent + " の宣言が要ります"
			}
		}
	}

	// alias の所有の根拠の鍵は、alias と同じ region に在る。
	for _, n := range d.Kinds["kms-alias"].Names {
		if !slices.ContainsFunc(d.Kinds["kms-key"].Keys, func(k KeyOutputs) bool { return k.Region == n.Region }) {
			return "kinds の kms-alias の " + n.Name + " と同じ region の kms-key の宣言が要ります"
		}
	}

	// 掃除の道（leftovers・postcheck・sandbox-cleanup）は、置き場が run の region の1つである前提で組まれている。
	if d.spread() && d.Deletes() {
		return "run の region のほかに資源を置く usecase（要素の region か、置き場の決まった種類）は、どの種類の delete も none にします"
	}

	// 空の一覧を受ける種類（Kind.EmptyOK）は、掃除の job の照合が正の対照を持たないので、消す種類と一緒に宣言できない。
	for _, name := range slices.Sorted(maps.Keys(d.Kinds)) {
		if k, _ := LookupKind(name); k.EmptyOK && d.Deletes() {
			return "kinds の " + name + " を宣言する usecase は、どの種類の delete も none にします"
		}
	}

	if reason := d.invalidResidue(); reason != "" {
		return reason
	}

	return d.invalidSteps()
}

// spread は、宣言が、run の region のほかに置きうる資源（region を書いた要素か、Kind.Place の種類）を持つかを返します。
func (d Declaration) spread() bool {
	for name, kd := range d.Kinds {
		if k, _ := LookupKind(name); k.Place != "" {
			return true
		}

		if slices.ContainsFunc(kd.Names, func(n Name) bool { return n.Region != "" }) ||
			slices.ContainsFunc(kd.Keys, func(k KeyOutputs) bool { return k.Region != "" }) {
			return true
		}
	}

	return false
}

// Places は、宣言の資源の置き場（region）を、run の region を先頭に、重なりなしで返します。資源が1つも落ちない region は返さない。
func (d Declaration) Places(run string) []string {
	seen := map[string]bool{}

	for name, kd := range d.Kinds {
		k, _ := LookupKind(name)

		switch {
		case k.Place != "":
			seen[k.Place] = true
		case k.Identity == ByParent:
			// 親の要素が落ちる置き場に落ちる（親は必ず宣言されている）。
		case len(kd.Names)+len(kd.Keys) == 0:
			seen[run] = true
		}

		for _, n := range kd.Names {
			if k.Place == "" {
				seen[place(n.Region, run)] = true
			}
		}

		for _, key := range kd.Keys {
			seen[place(key.Region, run)] = true
		}
	}

	rest := slices.Sorted(maps.Keys(seen))
	rest = slices.DeleteFunc(rest, func(p string) bool { return p == run })

	if seen[run] {
		return append([]string{run}, rest...)
	}

	return rest
}

// At は、置き場 at に落ちる資源だけを持つ宣言を返します。run は run の region。落ちる資源が無い種類は、種類ごと持たない。
// 親の名前で見分ける種類は、親の要素が落ちる置き場に落ちる。期待残存（residue）は、その種類を持つ宣言にだけ付く。返り値は、
// 読んだ宣言の一部で、宣言の形の検査（invalid）を通る形とは限らない。
func (d Declaration) At(at, run string) Declaration {
	view := d
	view.Kinds = map[string]KindDecl{}

	for name, kd := range d.Kinds {
		k, _ := LookupKind(name)

		if k.Place != "" || k.Identity == ByTaggedID || k.Identity == ByMembership {
			if place(k.Place, run) == at {
				view.Kinds[name] = kd
			}

			continue
		}

		if k.Identity == ByParent {
			continue
		}

		kd.Names = slices.DeleteFunc(slices.Clone(kd.Names), func(n Name) bool { return place(n.Region, run) != at })
		kd.Keys = slices.DeleteFunc(slices.Clone(kd.Keys), func(key KeyOutputs) bool { return place(key.Region, run) != at })

		if len(kd.Names)+len(kd.Keys) > 0 {
			view.Kinds[name] = kd
		}
	}

	for name, kd := range d.Kinds {
		if k, _ := LookupKind(name); k.Identity == ByParent {
			if _, parent := view.Kinds[k.Parent]; parent {
				view.Kinds[name] = kd
			}
		}
	}

	view.Residue = slices.DeleteFunc(slices.Clone(d.Residue), func(r Residue) bool {
		_, ok := view.Kinds[r.Kind]

		return !ok
	})

	return view
}

// Deletes は、宣言が、消す種類（delete が none でない種類）を1つでも持つかを返します。
func (d Declaration) Deletes() bool {
	for _, kd := range d.Kinds {
		if kd.Delete != DeleteNone {
			return true
		}
	}

	return false
}

// invalid は、種類 k の宣言の形の誤りと、その宣言が名指す output の名前を返します。
func (kd KindDecl) invalid(k Kind) ([]string, string) {
	var outputs []string

	if k.Identity == ByTaggedID {
		if len(kd.Names) > 0 || kd.NamesOutput != "" || len(kd.Keys) > 0 || kd.Count != 0 || len(kd.IDOutputs) < 1 || len(kd.IDOutputs) > 99 {
			return nil, "id_outputs（1 から 99。names・keys・count は書けません）"
		}

		for _, name := range kd.IDOutputs {
			if !outputPattern.MatchString(name) {
				return nil, "id_outputs の output の名前"
			}
		}

		return slices.Clone(kd.IDOutputs), ""
	}

	if k.Identity == ByMembership || k.Identity == ByParent {
		if len(kd.Names) > 0 || kd.NamesOutput != "" || len(kd.Keys) > 0 || len(kd.IDOutputs) > 0 || kd.Count < 1 || kd.Count > 99 {
			return nil, "count（1 から 99。names・keys・id_outputs は書けません）"
		}

		return nil, ""
	}

	if k.Identity == ByKey {
		if len(kd.Names) > 0 || kd.NamesOutput != "" || len(kd.IDOutputs) > 0 || kd.Count != 0 || len(kd.Keys) < 1 || len(kd.Keys) > 99 {
			return nil, "keys（1 から 99。names は書けません）"
		}

		for _, key := range kd.Keys {
			if !outputPattern.MatchString(key.ARNOutput) || !outputPattern.MatchString(key.IDOutput) {
				return nil, "keys の output の名前"
			}

			if !validRegion(k, key.Region) {
				return nil, "keys の region"
			}

			outputs = append(outputs, key.ARNOutput, key.IDOutput)
		}

		return outputs, ""
	}

	if len(kd.Keys) > 0 || len(kd.IDOutputs) > 0 || kd.Count != 0 || len(kd.Names) < 1 || len(kd.Names) > 99 {
		return nil, "names（1 から 99。keys は書けません）"
	}

	names := make([]string, 0, len(kd.Names))

	pattern := namePattern
	if k.name != nil {
		pattern = k.name
	}

	for _, n := range kd.Names {
		literal := n.Name
		if k.Token {
			literal = strings.Replace(literal, AccountRegionToken, "0", 1)
		}

		// 語の当たる並び（12桁の数字で始まる）を字面で書いた name は、語を持つ name と同じ実物の名前に当たりうる。
		if !pattern.MatchString(literal) || (k.Token && accountPattern.MatchString(n.Name)) {
			return nil, "names の name"
		}

		// 同じ名前は、置き場が違えば別の資源である（PerRegion の種類は、run の region と ExtraRegion に同じ名前を置ける）。
		names = append(names, n.Name+"@"+n.Region)

		switch {
		case !validRegion(k, n.Region):
			return nil, "names の region（この種類は書けないか、" + ExtraRegion + " でない）"
		case kd.NamesOutput != "" && n.Region != "":
			return nil, "names の region（names_output と一緒には書けません）"
		case kd.NamesOutput != "" && n.Output != "":
			return nil, "names の output（names_output と一緒には書けません）"
		case kd.NamesOutput == "" && !outputPattern.MatchString(n.Output):
			return nil, "names の output"
		case n.Output != "":
			outputs = append(outputs, n.Output)
		}
	}

	if duplicated(names) {
		return nil, "names（重なり）"
	}

	if kd.NamesOutput != "" {
		if !outputPattern.MatchString(kd.NamesOutput) {
			return nil, "names_output"
		}

		outputs = append(outputs, kd.NamesOutput)
	}

	return outputs, ""
}

// validRegion は、種類 k の要素が region を書けるかを返します。空（run の region）は、どの種類も書ける。
func validRegion(k Kind, region string) bool {
	return region == "" || (k.PerRegion && k.Place == "" && region == ExtraRegion)
}

// invalidFixtureVars は、fixture_vars が、欠けるか、FixtureVarNames の外の名前か重なりを持つ理由を返します。
func (d Declaration) invalidFixtureVars() string {
	if d.FixtureVars == nil {
		return "fixture_vars がありません（fixture が project だけを受けるなら、空の配列を書きます）"
	}

	for _, name := range d.FixtureVars {
		if !slices.Contains(fixtureVarNames, name) {
			return "fixture_vars に、書ける名前でないものが在ります"
		}
	}

	if duplicated(d.FixtureVars) {
		return "fixture_vars（重なり）"
	}

	return ""
}

func (d Declaration) invalidResidue() string {
	seen := map[string]bool{}

	for _, r := range d.Residue {
		k, _ := LookupKind(r.Kind)

		switch {
		case k.Identity != ByKey || seen[r.Kind]:
			return "residue の kind（宣言した、ID で見分ける種類を1つずつ）"
		case r.State != "PendingDeletion":
			// destroy の後の鍵が取れる状態は削除待ちだけで、ほかの状態を期待残存にすると、消えていない鍵を通す。
			return "residue の state は PendingDeletion だけを受けます"
		case r.DeletionAfterDays < 7 || r.DeletionAfterDays > 30:
			return "residue の deletion_after_days は 7 から 30（KMS の削除の猶予の範囲）"
		case r.ToleranceHours < 1 || r.ToleranceHours > 72:
			return "residue の tolerance_hours は 1 から 72"
		}

		if _, declared := d.Kinds[r.Kind]; !declared {
			return "residue の kind（宣言した、ID で見分ける種類を1つずつ）"
		}

		seen[r.Kind] = true
	}

	// 鍵（ByKey）は、destroy の後の期待残存を、消し方に依らず宣言する（残存の照合が、その状態と窓で照らす）。
	for _, k := range Kinds() {
		if _, declared := d.Kinds[k.Name]; declared && k.Identity == ByKey && !seen[k.Name] {
			return "residue に " + k.Name + " がありません"
		}
	}

	return ""
}

func (d Declaration) invalidSteps() string {
	if len(d.Probes) == 0 || duplicated(d.Probes) {
		return "probes（1件以上で、重なりなし）"
	}

	for _, p := range d.Probes {
		if !probePattern.MatchString(p) || reservedStep(p) {
			return "probes（形の外か、共通の段か " + ListCommand + " と同じ名前）"
		}
	}

	// 段の結果は名前ごとに1つの file なので、3つの一覧をまたいで重なりを拒む。
	if duplicated(slices.Concat(d.PreProbes, d.Probes, d.PostProbes)) {
		return "pre_probes・post_probes（重なりなしで、ほかの一覧とも重ならない）"
	}

	for name, steps := range map[string][]string{"pre_probes": d.PreProbes, "post_probes": d.PostProbes} {
		for _, p := range steps {
			if !probePattern.MatchString(p) || reservedStep(p) {
				return name + "（形の外か、共通の段か " + ListCommand + " と同じ名前）"
			}
		}
	}

	if !slices.Equal(d.Destroy, []string{"not-empty", "empty-versions", "clean"}) && !slices.Equal(d.Destroy, []string{"clean"}) {
		return `destroy は ["not-empty","empty-versions","clean"] か ["clean"]`
	}

	return ""
}

// Steps は、verdict が結果を読む段の名前を、検証の入口（scripts/replica-run）が起動する順に返します。
func (d Declaration) Steps() []string {
	steps := slices.Concat(d.PreProbes, []string{StepApply, StepPresent, StepDrift}, d.Probes)

	if d.DestroysVersions() {
		steps = append(steps, StepDestroyNotEmpty, StepEmptyVersions)
	}

	steps = append(steps, StepDestroyClean)

	return append(append(steps, d.PostProbes...), StepResidue)
}

// 段の区分（Step.When・StepSpec.When）。宣言の pre_probes・probes・post_probes のどれに在るか。
const (
	WhenPre   = "pre"
	WhenProbe = ""
	WhenPost  = "post"
)

// MatchesSteps は、段の登録 specs が、宣言の pre_probes・probes・post_probes の段を、名前と区分のどちらもちょうど同じに
// 持つかを返します。
func (d Declaration) MatchesSteps(specs []StepSpec) bool {
	want := map[string]string{}

	for when, names := range map[string][]string{WhenPre: d.PreProbes, WhenProbe: d.Probes, WhenPost: d.PostProbes} {
		for _, n := range names {
			want[n] = when
		}
	}

	got := map[string]string{}
	for _, s := range specs {
		got[s.Name] = s.When
	}

	return len(specs) == len(got) && maps.Equal(want, got)
}

// ProbeSteps は、宣言の検証の段を、pre_probes、probes、post_probes の順に返します。
func (d Declaration) ProbeSteps() []string {
	return slices.Concat(d.PreProbes, d.Probes, d.PostProbes)
}

// DestroysVersions は、destroy が、版の残る Bucket で止まる段と版を消す段を持つかを返します。
func (d Declaration) DestroysVersions() bool {
	return len(d.Destroy) == 3
}

// Count は、宣言が kind の種類に期待する資源の数（名前で見分ける種類は名前の数、鍵は keys の数、記録の ID で見分ける種類は
// id_outputs の数、所属で見分ける種類は count、親の名前で見分ける種類は count に親の名前の数を掛けた数）を返します。宣言に
// 無い種類は 0。
func (d Declaration) Count(kind string) int {
	if k, _ := LookupKind(kind); k.Identity == ByParent {
		return d.Kinds[kind].Count * len(d.Kinds[k.Parent].Names)
	}

	return d.Recorded(kind) + d.Kinds[kind].Count
}

// Recorded は、apply の記録が kind の種類に持つ識別子の数を返します。所属で見分ける種類（ByMembership）は、記録に識別子を
// 持たないので 0。宣言に無い種類も 0。
func (d Declaration) Recorded(kind string) int {
	return len(d.Kinds[kind].Names) + len(d.Kinds[kind].Keys) + len(d.Kinds[kind].IDOutputs)
}

// Suffixes は、kind の種類の、複製の名前の `<複製の project>-` の後ろを、宣言の順に返します。
func (d Declaration) Suffixes(kind string) []string {
	names := make([]string, 0, len(d.Kinds[kind].Names))
	for _, n := range d.Kinds[kind].Names {
		names = append(names, n.Name)
	}

	return names
}

// Outputs は、宣言が名指す fixture の output の名前（region を含む）を、名前の順で返します。
func (d Declaration) Outputs() []string {
	outputs := []string{"region"}

	for name, kd := range d.Kinds {
		k, _ := LookupKind(name)
		used, _ := kd.invalid(k)
		outputs = append(outputs, used...)
	}

	slices.Sort(outputs)

	return outputs
}

// ResidueOf は、kind の種類の期待残存を返します。
func (d Declaration) ResidueOf(kind string) (Residue, bool) {
	i := slices.IndexFunc(d.Residue, func(r Residue) bool { return r.Kind == kind })
	if i < 0 {
		return Residue{}, false
	}

	return d.Residue[i], true
}

// ProjectPattern は、複製の project の正規表現の断片（接頭辞に [0-9a-z] を2文字から上限まで続けた形）を返します。
func (d Declaration) ProjectPattern() string {
	return fmt.Sprintf(`%s[0-9a-z]{2,%d}`, regexp.QuoteMeta(d.NamePrefix), d.ProjectMaxLength-len(d.NamePrefix))
}

// RunPattern は、複製の project（run の tag の値）の形を返します。
func (d Declaration) RunPattern() *regexp.Regexp {
	return regexp.MustCompile(`^` + d.ProjectPattern() + `$`)
}

// Form は、kind の種類の、どの run のものでもよい複製の名前の形を返します。宣言に無いか、名前で見分けない種類なら nil。
func (d Declaration) Form(kind, region string) *regexp.Regexp {
	k, _ := LookupKind(kind)

	return k.Form(d.ProjectPattern(), d.Suffixes(kind), region)
}

// PrefixCollision は、宣言どうしの接頭辞が同じか、片方が他方の前方一致になる組の usecase の名前を返します。無ければ空。
// 前方一致の接頭辞は、短いほうの複製の project の形が、長いほうの run の名前を受ける。
func PrefixCollision(decls []Declaration) (string, string) {
	for i, a := range decls {
		for _, b := range decls[i+1:] {
			if strings.HasPrefix(a.NamePrefix, b.NamePrefix) || strings.HasPrefix(b.NamePrefix, a.NamePrefix) {
				return a.Usecase, b.Usecase
			}
		}
	}

	return "", ""
}

func duplicated(values []string) bool {
	sorted := slices.Sorted(slices.Values(values))

	return len(slices.Compact(sorted)) != len(values)
}

// DeclaredKinds は、宣言した種類の公開の語を、種類の表の順（公開の行に並べる順）で返します。
func (d Declaration) DeclaredKinds() []string {
	var names []string

	for _, k := range Kinds() {
		if _, ok := d.Kinds[k.Name]; ok {
			names = append(names, k.Name)
		}
	}

	return names
}
