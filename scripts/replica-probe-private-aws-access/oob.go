package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// injectStep は、帯域外の関連付けを作る段の名前。oob-plan と oob-restore は、この段の結果が 0 のときだけ起動する。
	injectStep = "oob-inject"
	// injectService は、帯域外の関連付けを作る interface 型の endpoint の service。
	injectService = "logs"

	// 保存する plan の、作業ディレクトリからの相対の名前。oob-restore は、oob-plan の plan を使わず、自分で取り直す。
	planFile        = "oob.tfplan"
	restorePlanFile = "oob-restore.tfplan"

	// 関連付けを変えた endpoint が available へ戻るのを待つ回数と間隔（合わせて5分）。
	pollAttempts = 30
	pollInterval = 10 * time.Second
)

// associationAttrs は、帯域外の関連付けを戻す update が変えてよい、aws_vpc_endpoint の属性。
var associationAttrs = []string{"route_table_ids", "security_group_ids", "subnet_ids"}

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
// endpoint から Route Table を外し、読み直した関連付けが変えたとおりで available であることを確かめます。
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

// injected は、この run の oob-inject の結果が 0 であること（帯域外の関連付けが、2つとも作られたこと）を確かめます。
// 結果が無いか、0 でなければ replica.ErrPrecondition にする —— 変えていない複製に対する plan と apply は、判定にならない。
func injected(s *replica.Stage) error {
	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, replica.ResultsDir, injectStep))
	if err != nil || string(raw) != "0\n" {
		return xerrors.Wrap(replica.ErrPrecondition, injectStep+" の結果が 0 でない")
	}

	return nil
}

// change は、`terraform show -json` の resource_changes の1つの要素のうち、段が読むもの。
type change struct {
	Address string
	Actions []string
	// Before と After は、変更の前後の属性。Unknown は after_unknown（apply の後に決まる値の所だけが true の、After と同じ形）。
	Before, After, Unknown map[string]json.RawMessage
}

// parsePlan は、`terraform show -json <plan>` の出力から、no-op でない変更を返します。JSON でないもの、resource_changes が
// 無いか空のもの、address か actions の欠けた要素は replica.ErrResponse にする。
func parsePlan(raw []byte) ([]change, error) {
	var body struct {
		Changes []struct {
			Address string `json:"address"`
			Change  *struct {
				Actions []string                   `json:"actions"`
				Before  map[string]json.RawMessage `json:"before"`
				After   map[string]json.RawMessage `json:"after"`
				Unknown map[string]json.RawMessage `json:"after_unknown"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Changes) == 0 {
		return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: resource_changes が無いか、空")
	}

	var changes []change

	for _, c := range body.Changes {
		if c.Address == "" || c.Change == nil || len(c.Change.Actions) == 0 {
			return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: address か actions がありません")
		}

		if !slices.Equal(c.Change.Actions, []string{"no-op"}) {
			changes = append(changes, change{Address: c.Address, Actions: c.Change.Actions, Before: c.Change.Before, After: c.Change.After, Unknown: c.Change.Unknown})
		}
	}

	return changes, nil
}

// planFaults は、plan の変更 changes が、「この run の2つの endpoint（logs の interface 型と S3 の gateway 型）の、関連付けを
// 宣言へ戻す in-place の update だけ」から外れる点を、固定の文で返します。合えば空。
//
// 変更はちょうど2つで、address は2つの endpoint、actions は update だけ。変更の後の関連付けは宣言とちょうど同じ集合。
// 変更の前後で値が違う属性は associationAttrs の中だけ（apply の後に決まる属性は数えない —— 構成が決める値ではない）。
// direction が true なら、変更の前が oob-inject の変えたとおり（足した Security Group を含み、外した subnet を含まず、
// Route Table が空）であることも求める。
func planFaults(changes []change, rec replica.Record, direction bool) []string {
	by := map[string]change{}
	for _, c := range changes {
		by[c.Address] = c
	}

	iface, okI := by[interfaceAddress(injectService)]
	gw, okG := by[gatewayAddress]

	if len(changes) != 2 || !okI || !okG {
		return []string{"変更が、2つの endpoint ちょうどでない"}
	}

	var faults []string

	for _, c := range changes {
		if !slices.Equal(c.Actions, []string{"update"}) {
			faults = append(faults, "in-place の update でない変更が在る")
		}

		for _, key := range slices.Sorted(maps.Keys(merged(c.Before, c.After))) {
			if !anyUnknown(c.Unknown[key]) && !bytes.Equal(compact(c.Before[key]), compact(c.After[key])) && !slices.Contains(associationAttrs, key) {
				faults = append(faults, "関連付けのほかの属性が変わる")

				break
			}
		}
	}

	set := func(m map[string]json.RawMessage, key string) []string {
		ids, _ := stringSet(m[key])

		return ids
	}
	wantI, wantG := declared(rec, injectService), declared(rec, gatewayService)

	if !sameSet(set(iface.After, "security_group_ids"), wantI.Groups) || !sameSet(set(iface.After, "subnet_ids"), wantI.Subnets) || !sameSet(set(gw.After, "route_table_ids"), wantG.Routes) {
		faults = append(faults, "変更の後の関連付けが、宣言と違う")
	}

	if direction {
		gotI, gotG := injectedForm(rec)

		if !sameSet(set(iface.Before, "security_group_ids"), gotI.Groups) || !sameSet(set(iface.Before, "subnet_ids"), gotI.Subnets) || !sameSet(set(gw.Before, "route_table_ids"), gotG.Routes) {
			faults = append(faults, "変更の前の関連付けが、帯域外に変えたとおりでない")
		}
	}

	return faults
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

// compact は、JSON の値を、空白を除いた字面にします。JSON でなければ、そのまま返す。
func compact(raw json.RawMessage) []byte {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return raw
	}

	return buf.Bytes()
}

// planFixture は、fixture の plan を path へ保存し、差分が在れば（終了コード 2）、保存した plan の no-op でない変更を返します。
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

// oobPlan は、oob-inject が作った帯域外の関連付けが、fixture の plan の差分に、2つの endpoint の関連付けを宣言へ戻す
// update として出ることを確かめます。差分が無ければ NG。
func oobPlan(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := injected(s); err != nil {
		return err
	}

	changes, code, err := planFixture(s, filepath.Join(s.Args.Work, planFile))
	if err != nil {
		return err
	}

	switch faults := planFaults(changes, rec, true); {
	case code == 0:
		s.Report.Fail("帯域外の関連付けが、plan の差分に出ない", replica.ExitFields(code)...)
	case len(faults) > 0:
		s.Report.Fail("plan の差分が、帯域外の関連付けを宣言へ戻す update だけでない: " + strings.Join(faults, "、"))
	default:
		s.Report.OK("帯域外の関連付けが、2つの endpoint の関連付けを宣言へ戻す update として plan の差分に出る")
	}

	return nil
}

// oobRestore は、帯域外の関連付けを、fixture の apply で宣言へ戻し、戻した後の plan に差分が無いことを確かめます。
//
// oob-plan の保存した plan を使わず、自分で plan を取り直す。差分が、2つの endpoint の関連付けを宣言へ戻す in-place の
// update だけであることを確かめてから、その plan だけを apply する。差分がそれ以外なら、apply せずに NG にする（複製は、
// 検証の driver の destroy が消す）。保存した plan を持たない apply（-auto-approve）は起動しない。
func oobRestore(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := injected(s); err != nil {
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

	if faults := planFaults(changes, rec, false); len(faults) > 0 {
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

// oobVerify は、oob-restore の後の5つの endpoint が available で、関連付けが宣言とちょうど同じ集合であることを、aws の
// 読み取りで確かめます。
func oobVerify(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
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
