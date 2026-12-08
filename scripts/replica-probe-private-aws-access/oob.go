package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// injectStep は、帯域外の関連付けを作る段の名前。oob-plan と oob-restore は、この段の結果が 0 でなければ terraform を起動しない。
	injectStep = "oob-inject"
	// restoreStep は、帯域外の関連付けを宣言へ戻す段の名前。oob-verify は、この段の結果が 0 でなければ aws を起動しない。
	restoreStep = "oob-restore"
	// injectService は、帯域外の関連付けを作る interface 型の endpoint の service。
	injectService = "logs"

	// 保存する plan の、作業ディレクトリからの相対の名前。
	planFile        = "oob.tfplan"
	restorePlanFile = "oob-restore.tfplan"
	// targetsFile は、oob-inject が関連付けを書き換えた2つの endpoint の ID を置く、作業ディレクトリからの相対の名前。
	targetsFile = "oob-targets.json"

	// 関連付けを変えた endpoint を読み直す回数の上限と、読み直しの間の待ち。
	pollAttempts = 30
	pollInterval = 10 * time.Second
)

// associationAttrs は、aws_vpc_endpoint の、関連付けの属性。帯域外の関連付けを戻す update が変えてよいのは、interface 型は
// interfaceAttrs、gateway 型は gatewayAttrs だけ。
var (
	associationAttrs = []string{"route_table_ids", "security_group_ids", "subnet_ids"}
	interfaceAttrs   = []string{"security_group_ids", "subnet_ids"}
	gatewayAttrs     = []string{"route_table_ids"}
)

// pickTarget は、eps のうち、service が region の service で型が typ の endpoint を、ただ1つに決めて返します。候補が無いか、
// 2つ以上在れば false を返す。
func pickTarget(eps []endpoint, region, service, typ string) (endpoint, bool) {
	var found []endpoint

	for _, ep := range eps {
		if ep.Service == serviceName(region, service) && ep.Type == typ {
			found = append(found, ep)
		}
	}

	if len(found) != 1 {
		return endpoint{}, false
	}

	return found[0], true
}

// owned は、ep が、複製の project が run の、この usecase の複製の tag の対を持つかを返します。
func owned(ep endpoint, run string) bool {
	return ep.Tags[replica.RunTagKey] == run && ep.Tags[replica.UsecaseTagKey] == usecase
}

// injectedForm は、oob-inject が変えた後の、interface 型と gateway 型の対象の関連付けを返します。interface 型は、消費者の
// 役の Security Group を1つ足し、2つ目の AZ の subnet を外す。gateway 型は、Route Table を外す。
func injectedForm(rec replica.Record) (association, association) {
	base := declared(rec, injectService)

	return association{Subnets: []string{rec.Outputs[outSubnetA]}, Groups: append(slices.Clone(base.Groups), rec.Outputs[outAppGroup]), Routes: []string{}},
		association{Subnets: []string{}, Groups: []string{}, Routes: []string{}}
}

// oobInject は、帯域外の関連付けを作ります（inject を見よ）。
func oobInject(s *replica.Stage) error {
	return inject(s, time.Sleep)
}

// inject は、複製の logs の interface 型の endpoint に消費者の役の Security Group を足して subnet を1つ外し、S3 の gateway 型の
// endpoint から Route Table を外し、読み直した関連付けが変えたとおりで available であることを確かめます。読み直した2つの
// endpoint の ID は、確かめを出す前に、作業ディレクトリへ書く（writeTargets）。
//
// 書き込みの前に、対象を、記録の VPC に属する endpoint の中から service と型でただ1つずつに決め、どちらも、この run の
// tag の対を持ち、available で、関連付けが宣言どおりであることを確かめる。1つでも欠ければ、書き込まずに
// replica.ErrPrecondition にする（ADR-0702 決定26）。1つ目の書き込みが通らなければ、2つ目を打たない。
func inject(s *replica.Stage, sleep func(time.Duration)) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	region, aws, vpc := s.Args.Region, s.Env.AWS, rec.Outputs[outVPC]

	eps, err := readEndpoints(aws, region, vpc)
	if err != nil {
		return err
	}

	iface, okI := pickTarget(eps, region, injectService, typeInterface)
	gw, okG := pickTarget(eps, region, gatewayService, typeGateway)

	if !okI || !okG || !owned(iface, s.Args.Run) || !owned(gw, s.Args.Run) ||
		len(associationFaults(iface, declared(rec, injectService))) > 0 || len(associationFaults(gw, declared(rec, gatewayService))) > 0 {
		return xerrors.Wrap(replica.ErrPrecondition, "書き込みの対象の endpoint を、この run の宣言どおりの複製と確かめられない")
	}

	tail := []string{"--region", region, "--output", "json"}

	for _, w := range []struct {
		what string
		args []string
	}{
		{injectService + " の endpoint の関連付けの書き換えの要求", []string{
			"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", iface.ID, "--add-security-group-ids", rec.Outputs[outAppGroup], "--remove-subnet-ids", rec.Outputs[outSubnetC],
		}},
		{gatewayService + " の endpoint の Route Table の取り外しの要求", []string{"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", gw.ID, "--remove-route-table-ids", rec.Outputs[outRouteTable]}},
	} {
		_, rej, err := replica.Try(aws, slices.Concat(w.args, tail)...)

		switch {
		case err != nil:
			return err
		case rej != nil:
			s.Report.Fail(w.what+"が、通らなかった", rej.Fields...)

			return nil
		}
	}

	wantI, wantG := injectedForm(rec)

	for i := 1; ; i++ {
		if eps, err = readEndpoints(aws, region, vpc); err != nil {
			return err
		}

		gotI, okI := pickTarget(eps, region, injectService, typeInterface)
		gotG, okG := pickTarget(eps, region, gatewayService, typeGateway)

		if !okI || !okG || gotI.ID != iface.ID || gotG.ID != gw.ID {
			return xerrors.Wrap(replica.ErrResponse, "書き込んだ endpoint が、読み直した応答に無い")
		}

		faultsI, faultsG := associationFaults(gotI, wantI), associationFaults(gotG, wantG)
		if len(faultsI)+len(faultsG) > 0 && i < pollAttempts {
			sleep(pollInterval)

			continue
		}

		if err := writeTargets(s, targets{Interface: gotI.ID, Gateway: gotG.ID}); err != nil {
			return err
		}

		for _, c := range []struct {
			service string
			faults  []string
		}{{injectService, faultsI}, {gatewayService, faultsG}} {
			if len(c.faults) > 0 {
				s.Report.Fail(c.service + " の endpoint が、帯域外に変えたとおりにならない: " + strings.Join(c.faults, "、"))
			} else {
				s.Report.OK(c.service + " の endpoint は、帯域外に変えたとおりの関連付けで available")
			}
		}

		return nil
	}
}

// passed は、この run の段 step の結果が 0 であることを確かめます。結果が無いか、0 でなければ replica.ErrPrecondition にする
// —— 前の段が合わなかった複製に対する plan・apply・読み取りは、判定にならない。
func passed(s *replica.Stage, step string) error {
	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, replica.ResultsDir, step))
	if err != nil || string(raw) != "0\n" {
		return xerrors.Wrap(replica.ErrPrecondition, step+" の結果が 0 でない")
	}

	return nil
}

// targets は、oob-inject が関連付けを書き換えた、interface 型と gateway 型の endpoint の ID。
type targets struct {
	Interface string `json:"interface"`
	Gateway   string `json:"gateway"`
}

// writeTargets は、ids を、作業ディレクトリの targetsFile へ、所有者だけが読める権限で書きます。書けなければ
// replica.ErrPrecondition にする。
func writeTargets(s *replica.Stage, ids targets) error {
	raw, _ := json.Marshal(ids)

	if err := s.Env.WriteFile(filepath.Join(s.Args.Work, targetsFile), raw, 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "書き換えた endpoint の ID を、作業ディレクトリへ書けない")
	}

	return nil
}

// readTargets は、writeTargets が書いた ID を読みます。file が無いか読めないもの、JSON でないもの、同じ key の重なり、
// endpoint の ID の形でない値、2つが同じ値は replica.ErrPrecondition にする。
func readTargets(s *replica.Stage) (targets, error) {
	var ids targets

	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, targetsFile))
	if err != nil || json.Unmarshal(raw, &ids) != nil || replica.DuplicateKey(raw) {
		return targets{}, xerrors.Wrap(replica.ErrPrecondition, injectStep+" が書き換えた endpoint の ID を読めない")
	}

	if pattern := idPattern("vpc-endpoint"); !pattern.MatchString(ids.Interface) || !pattern.MatchString(ids.Gateway) || ids.Interface == ids.Gateway {
		return targets{}, xerrors.Wrap(replica.ErrPrecondition, injectStep+" が書き換えた endpoint の ID を読めない")
	}

	return ids, nil
}

// change は、`terraform show -json` の resource_changes の1つの要素のうち、段が読むもの。
type change struct {
	Address string
	Actions []string
	// Carried は、取り込み（change.importing）か、移動（address と違う previous_address）を伴うか。
	Carried bool
	// Before と After は、変更の前後の属性。Unknown は after_unknown（apply の後に決まる値の所だけが true の、After と同じ形）。
	Before, After, Unknown map[string]json.RawMessage
}

// parsePlan は、`terraform show -json <plan>` の出力から、変更（no-op でない actions か、取り込みか、移動を持つ要素）を
// 返します。JSON でないもの、同じ key の重なり、resource_changes が無いか空のもの、address か actions の欠けた要素は
// replica.ErrResponse にする。
func parsePlan(raw []byte) ([]change, error) {
	var body struct {
		Changes []struct {
			Address  string `json:"address"`
			Previous string `json:"previous_address"`
			Change   *struct {
				Actions   []string                   `json:"actions"`
				Importing json.RawMessage            `json:"importing"`
				Before    map[string]json.RawMessage `json:"before"`
				After     map[string]json.RawMessage `json:"after"`
				Unknown   map[string]json.RawMessage `json:"after_unknown"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || replica.DuplicateKey(raw) || len(body.Changes) == 0 {
		return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: JSON でないか、同じ key が2回在るか、resource_changes が無いか、空")
	}

	var changes []change

	for _, c := range body.Changes {
		if c.Address == "" || c.Change == nil || len(c.Change.Actions) == 0 {
			return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: address か actions がありません")
		}

		carried := (len(c.Change.Importing) > 0 && string(c.Change.Importing) != "null") || (c.Previous != "" && c.Previous != c.Address)

		if carried || !slices.Equal(c.Change.Actions, []string{"no-op"}) {
			changes = append(changes, change{
				Address: c.Address, Actions: c.Change.Actions, Carried: carried, Before: c.Change.Before, After: c.Change.After, Unknown: c.Change.Unknown,
			})
		}
	}

	return changes, nil
}

// planFaults は、plan の変更 changes が、「oob-inject が関連付けを書き換えた2つの endpoint（ids）の、帯域外に変えた関連付けを
// 宣言へ戻す in-place の update だけ」から外れる点を、固定の文で返します。合えば空。
//
// 変更はちょうど2つで、address は logs の interface 型と S3 の gateway 型の endpoint、actions は update だけで、取り込みも
// 移動も伴わない。変更の前後で値が違ってよい属性は、interface 型は interfaceAttrs、gateway 型は gatewayAttrs だけ（全体が
// apply の後に決まる属性は比べず、一部が決まる属性は、決まっている部分を比べる）。関連付けの3つの属性は、apply の後に決まる
// 値を持たない。ここまでに外れる点が在れば、それだけを返す。
//
// 続けて、変更の前の id が ids と同じこと、変更の後の3つの属性が宣言とちょうど同じ集合であること、変更の前の3つの属性が
// oob-inject の変えたとおり（injectedForm）であることを求める。id か、前後の関連付けの欄を読めなければ（planAssociation）
// replica.ErrResponse にする。
func planFaults(changes []change, rec replica.Record, ids targets) ([]string, error) {
	by := map[string]change{}
	for _, c := range changes {
		by[c.Address] = c
	}

	iface, okI := by[interfaceAddress(injectService)]
	gw, okG := by[gatewayAddress]

	if len(changes) != 2 || !okI || !okG {
		return []string{"変更が、2つの endpoint ちょうどでない"}, nil
	}

	var faults []string

	add := func(when bool, fault string) {
		if when && !slices.Contains(faults, fault) {
			faults = append(faults, fault)
		}
	}

	fromI, fromG := injectedForm(rec)
	pairs := []struct {
		c        change
		may      []string
		id       string
		from, to association
	}{
		{iface, interfaceAttrs, ids.Interface, fromI, declared(rec, injectService)},
		{gw, gatewayAttrs, ids.Gateway, fromG, declared(rec, gatewayService)},
	}

	for _, p := range pairs {
		add(!slices.Equal(p.c.Actions, []string{"update"}), "in-place の update でない変更が在る")
		add(p.c.Carried, "取り込み（import）か移動（moved）を伴う変更が在る")

		for _, key := range associationAttrs {
			add(anyUnknown(p.c.Unknown[key]), "関連付けの属性に、apply の後に決まる値が在る")
		}

		for _, key := range slices.Sorted(maps.Keys(merged(p.c.Before, p.c.After))) {
			add(!slices.Contains(p.may, key) && !knownEqual(p.c.Before[key], p.c.After[key], p.c.Unknown[key]), "戻す関連付けのほかの属性が変わる")
		}
	}

	if len(faults) > 0 {
		return faults, nil
	}

	same := func(a, b association) bool {
		return sameSet(a.Subnets, b.Subnets) && sameSet(a.Groups, b.Groups) && sameSet(a.Routes, b.Routes)
	}

	for _, p := range pairs {
		var id string

		before, okB := planAssociation(p.c.Before)
		after, okA := planAssociation(p.c.After)

		if !okB || !okA || json.Unmarshal(p.c.Before["id"], &id) != nil {
			return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: endpoint の id か、関連付けの欄を読めない")
		}

		add(id != p.id, "変更の対象が、"+injectStep+" が書き込んだ endpoint でない")
		add(!same(after, p.to), "変更の後の関連付けが、宣言と違う")
		add(!same(before, p.from), "変更の前の関連付けが、帯域外に変えたとおりでない")
	}

	return faults, nil
}

// idList は、plan の属性の値 raw を、文字列の配列として読みます。欄の欠け、null、配列でない値、文字列でない要素、空文字の
// 要素、重なった要素が在れば false を返す（endpoint policy の stringSet と違い、単一の文字列を受けず、重なりを畳まない）。
func idList(raw json.RawMessage) ([]string, bool) {
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || ids == nil || slices.Contains(ids, "") {
		return nil, false
	}

	if len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
		return nil, false
	}

	return ids, true
}

// planAssociation は、plan の変更の前か後の属性 attrs から、関連付けの3つの属性を読みます。どれか1つでも idList が
// 読めなければ false を返す。
func planAssociation(attrs map[string]json.RawMessage) (association, bool) {
	subnets, okS := idList(attrs["subnet_ids"])
	groups, okG := idList(attrs["security_group_ids"])
	routes, okR := idList(attrs["route_table_ids"])

	return association{Subnets: subnets, Groups: groups, Routes: routes}, okS && okG && okR
}

// merged は、a と b の key を合わせた map を返します。
func merged(a, b map[string]json.RawMessage) map[string]json.RawMessage {
	m := maps.Clone(a)
	if m == nil {
		m = map[string]json.RawMessage{}
	}

	maps.Copy(m, b)

	return m
}

// anyUnknown は、after_unknown の1つの属性の値 raw が、apply の後に決まる値（true）を、入れ子のどこかに持つかを返します。
func anyUnknown(raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}

	var walk func(any) bool

	walk = func(v any) bool {
		switch x := v.(type) {
		case bool:
			return x
		case []any:
			return slices.ContainsFunc(x, walk)
		case map[string]any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		}

		return false
	}

	return walk(v)
}

// knownEqual は、1つの属性の変更の前後の値 before と after が、after_unknown の値 unknown が true の所（apply の後に決まる
// 値）を除いて同じかを返します。object は key ごと、配列は同じ長さの要素ごとに辿る。無い値（空の raw と、object の無い key）と
// null は違う値と数え、数は字面で比べる。
func knownEqual(before, after, unknown json.RawMessage) bool {
	type absent struct{}

	decode := func(raw json.RawMessage) any {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()

		var v any
		if dec.Decode(&v) != nil {
			return absent{}
		}

		return v
	}
	at := func(m map[string]any, key string) any {
		if v, ok := m[key]; ok {
			return v
		}

		return absent{}
	}

	var same func(b, a, u any) bool

	same = func(b, a, u any) bool {
		if u == true {
			return true
		}

		switch x := a.(type) {
		case map[string]any:
			y, ok := b.(map[string]any)
			if !ok {
				return false
			}

			um, _ := u.(map[string]any)

			keys := maps.Clone(x)
			maps.Copy(keys, y)

			for key := range keys {
				if !same(at(y, key), at(x, key), um[key]) {
					return false
				}
			}

			return true
		case []any:
			y, ok := b.([]any)
			if !ok || len(x) != len(y) {
				return false
			}

			ul, _ := u.([]any)

			for i := range x {
				var ui any
				if i < len(ul) {
					ui = ul[i]
				}

				if !same(y[i], x[i], ui) {
					return false
				}
			}

			return true
		}

		return reflect.DeepEqual(b, a)
	}

	return same(decode(before), decode(after), decode(unknown))
}

// planFixture は、fixture の plan を path へ保存し、差分が在れば（終了コード 2）、保存した plan の変更（parsePlan）を返します。
// 2つ目の値は plan の終了コード（0 か 2）。ほかの終了コードと、show の失敗は replica.ErrTerraform にする。
func planFixture(s *replica.Stage, path string) ([]change, int, error) {
	out, code, err := s.FixtureTerraform(replica.FixtureOpts{State: true, Vars: true}, "plan", "-detailed-exitcode", "-input=false", "-json", "-out="+path)

	switch {
	case err != nil:
		return nil, 0, err
	case code == 0:
		return nil, 0, nil
	case code != 2:
		return nil, 0, replica.TerraformFailed(s.Report, out, code, "plan")
	}

	raw, shown, err := s.FixtureTerraform(replica.FixtureOpts{}, "show", "-json", path)

	switch {
	case err != nil:
		return nil, 0, err
	case shown != 0:
		return nil, 0, replica.TerraformFailed(s.Report, nil, shown, "show")
	}

	changes, err := parsePlan(raw)

	return changes, 2, err
}

// oobPlan は、oob-inject が作った帯域外の関連付けが、fixture の plan の差分に、oob-inject が書き換えた2つの endpoint の
// 関連付けを宣言へ戻す update として出ることを確かめます（planFaults）。差分が無ければ NG。oob-inject の結果が 0 でないか、
// 書き換えた endpoint の ID を読めなければ、terraform を起動せずに replica.ErrPrecondition にする。
func oobPlan(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := passed(s, injectStep); err != nil {
		return err
	}

	ids, err := readTargets(s)
	if err != nil {
		return err
	}

	changes, code, err := planFixture(s, filepath.Join(s.Args.Work, planFile))
	if err != nil {
		return err
	}

	if code == 0 {
		s.Report.Fail("帯域外の関連付けが、plan の差分に出ない", replica.ExitFields(code)...)

		return nil
	}

	faults, err := planFaults(changes, rec, ids)

	switch {
	case err != nil:
		return err
	case len(faults) > 0:
		s.Report.Fail("plan の差分が、帯域外の関連付けを宣言へ戻す update だけでない: " + strings.Join(faults, "、"))
	default:
		s.Report.OK("帯域外の関連付けが、2つの endpoint の関連付けを宣言へ戻す update として plan の差分に出る")
	}

	return nil
}

// oobRestore は、帯域外の関連付けを、fixture の apply で宣言へ戻し、戻した後の plan に差分が無いことを確かめます。
//
// oob-plan の保存した plan を使わず、自分で plan を取り直し、oob-plan と同じ確かめ（planFaults）に合うときだけ、その plan
// だけを apply する。合わなければ、apply せずに NG にする —— 確かめていない差分を当てない（複製は、検証の driver の destroy が
// 消す）。保存した plan を持たない apply（-auto-approve）は起動しない。
func oobRestore(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := passed(s, injectStep); err != nil {
		return err
	}

	ids, err := readTargets(s)
	if err != nil {
		return err
	}

	path := filepath.Join(s.Args.Work, restorePlanFile)

	changes, code, err := planFixture(s, path)
	if err != nil {
		return err
	}

	if code == 0 {
		s.Report.Fail("帯域外の関連付けが plan の差分に出ないので、apply で戻せない", replica.ExitFields(code)...)

		return nil
	}

	faults, err := planFaults(changes, rec, ids)
	if err != nil {
		return err
	}

	if len(faults) > 0 {
		s.Report.Fail("戻す plan の差分が、2つの endpoint の関連付けの update だけでないので、apply しない: " + strings.Join(faults, "、"))

		return nil
	}

	out, code, err := s.FixtureTerraform(replica.FixtureOpts{State: true}, "apply", "-input=false", "-json", path)

	switch {
	case err != nil:
		return err
	case code != 0:
		return replica.TerraformFailed(s.Report, out, code, "apply")
	}

	out, code, err = s.FixtureTerraform(replica.FixtureOpts{State: true, Vars: true}, "plan", "-detailed-exitcode", "-input=false", "-json")

	switch {
	case err != nil:
		return err
	case code == 0:
		s.Report.OK("帯域外の関連付けを apply で宣言へ戻し、戻した後の plan に差分が無い", replica.ExitFields(code)...)
	case code == 2:
		s.Report.Fail("apply で戻した後の plan に、差分が残る", replica.ExitFields(code)...)
	default:
		return replica.TerraformFailed(s.Report, out, code, "plan")
	}

	return nil
}

// oobVerify は、oob-restore が戻した後の5つの endpoint が available で、関連付けが宣言とちょうど同じ集合であることを、aws の
// 読み取りで確かめます。oob-restore の結果が 0 でなければ、aws を起動せずに replica.ErrPrecondition にする。
func oobVerify(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := passed(s, restoreStep); err != nil {
		return err
	}

	eps, err := readEndpoints(s.Env.AWS, s.Args.Region, rec.Outputs[outVPC])
	if err != nil {
		return err
	}

	by, reason := byService(eps, s.Args.Region)
	if reason != "" {
		s.Report.Fail("VPC の endpoint の集合が、宣言の service と違う: " + reason)

		return nil
	}

	checkAssociations(s.Report, by, rec)

	return nil
}
