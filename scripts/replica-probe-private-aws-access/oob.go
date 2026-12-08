package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// injectStep は、帯域外の関連付けを作る段の名前。oob-plan と oob-restore は、この段の結果が 0 でなければ terraform を起動しない。
	injectStep = "oob-inject"
	// restoreStep は、帯域外の関連付けを宣言へ戻す段の名前。oob-verify は、この段の結果が 0 か 1 でなければ aws を起動しない。
	// 復元が行われた証拠は、この段の結果の 0 が持つ。
	restoreStep = "oob-restore"
	// injectService は、帯域外の関連付けを作る interface 型の endpoint の service。
	injectService = "logs"

	// 保存する plan の、作業ディレクトリからの相対の名前。
	planFile        = "oob.tfplan"
	restorePlanFile = "oob-restore.tfplan"
	// targetsFile は、oob-inject が、run の名前と、関連付けを書き換えた2つの endpoint の ID を置く、作業ディレクトリからの相対の名前。
	targetsFile = "oob-targets.json"

	// 関連付けを変えた endpoint を読み直す回数の上限と、読み直しの間の待ち。
	pollAttempts = 30
	pollInterval = 10 * time.Second
)

// associationAttrs は、aws_vpc_endpoint の、関連付けの属性。帯域外の関連付けを戻す update が変えてよいのは、interface 型は
// interfaceAttrs、gateway 型は gatewayAttrs だけ。型が使わない残りの属性（interface 型の gatewayAttrs と、その逆）は、宣言が
// 空の集合で、usecase が引数に書かない。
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

// owned は、tag の map tags が、複製の project が run の、この usecase の複製の tag の対を持つかを返します。
func owned(tags map[string]string, run string) bool {
	return tags[replica.RunTagKey] == run && tags[replica.UsecaseTagKey] == usecase
}

// requireSpares は、oob-inject が endpoint へ足す、記録の予備の subnet と Route Table が、記録の VPC に属し、この run の tag の
// 対を持ち、予備の subnet の AZ に injectService の interface 型の endpoint service が在ることを確かめます。tag の対を
// 持たないか、その AZ に endpoint service が無ければ replica.ErrPrecondition にする。読めない応答と、別の VPC の要素は、
// 読み取り（readSpare・readServiceZones）が replica.ErrResponse にする。
func requireSpares(aws replica.AWSFunc, region, run string, rec replica.Record) error {
	vpc := rec.Outputs[outVPC]

	subnet, err := readSpare(aws, region, vpc, "subnet", rec.Outputs[outSubnetSpare])
	if err != nil {
		return err
	}

	table, err := readSpare(aws, region, vpc, "route-table", rec.Outputs[outRouteTableSpare])
	if err != nil {
		return err
	}

	if !owned(subnet.Tags, run) || !owned(table.Tags, run) {
		return xerrors.Wrap(replica.ErrPrecondition, "endpoint へ足す予備の subnet と Route Table を、この run の複製と確かめられない")
	}

	zones, err := readServiceZones(aws, region, injectService)
	if err != nil {
		return err
	}

	if !slices.Contains(zones, subnet.Zone) {
		return xerrors.Wrap(replica.ErrPrecondition, injectService+" の endpoint service が、予備の subnet の AZ に無い")
	}

	return nil
}

// injectedForm は、oob-inject が変えた後の、interface 型と gateway 型の対象の関連付けを返します。interface 型は、消費者の
// 役の Security Group と予備の subnet を足し、2つ目の AZ の subnet を外す。gateway 型は、予備の Route Table を足し、宣言の
// Route Table を外す。
func injectedForm(rec replica.Record) (association, association) {
	base := declared(rec, injectService)

	return association{
			Subnets: []string{rec.Outputs[outSubnetA], rec.Outputs[outSubnetSpare]},
			Groups:  append(slices.Clone(base.Groups), rec.Outputs[outAppGroup]), Routes: []string{},
		},
		association{Subnets: []string{}, Groups: []string{}, Routes: []string{rec.Outputs[outRouteTableSpare]}}
}

// fileOps は、writeTargets が、ID の file を置き直すのに使う file の操作。
type fileOps struct {
	// Lstat は、path の項目の種類を、symlink を辿らずに読む（os.Lstat）。
	Lstat func(path string) (fs.FileInfo, error)
	// Unlink は、path の項目を unlink する（unlink）。
	Unlink func(path string) error
	// Create は、path に、data を中身に持つ file を、排他に作る（createFile）。
	Create func(path string, data []byte) error
}

// hostFiles は、実物の file の操作。oobInject だけが使う。
var hostFiles = fileOps{Lstat: os.Lstat, Unlink: unlink, Create: createFile}

// unlink は、path の項目を unlink(2) で消します。項目が無ければ（ENOENT）、成功として返す。unlink は directory を消さない
// （os.Remove と違い、rmdir を試さない）ので、directory では失敗し、symlink では link そのものだけを消す。
func unlink(path string) error {
	if err := syscall.Unlink(path); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}

	return nil
}

// createFile は、path に、所有者だけが読み書きできる file を排他に作り（O_CREAT|O_EXCL）、data を書いて閉じます。同じ名前の
// ものが在れば、symlink でも、その先を辿らずに失敗する（在るものの権限と中身を引き継がない）。path の親 directory を
// os.Root で開き、その直下の名前として作る。作成・書き込み・close のどの失敗も返す。
func createFile(path string, data []byte) error {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}

	f, err := dir.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.Join(err, dir.Close())
	}

	_, werr := f.Write(data)

	return errors.Join(werr, f.Close(), dir.Close())
}

// oobInject は、帯域外の関連付けを作ります（inject を見よ）。
func oobInject(s *replica.Stage) error {
	return inject(s, time.Sleep, hostFiles)
}

// inject は、複製の logs の interface 型の endpoint に消費者の役の Security Group と予備の subnet を足して subnet を1つ外し、
// S3 の gateway 型の endpoint に予備の Route Table を足して宣言の Route Table を外し、読み直した関連付けが変えたとおり
// （injectedForm）で available であることを確かめます。読み直した2つの endpoint の ID は、確かめを出す前に、作業
// ディレクトリへ書く（writeTargets）。書けなければ、関連付けはもう変わっているので、error でなく NG にする（oob-plan と
// oob-restore は起動せず、複製は、検証の driver の destroy が消す）。
//
// 書き込みの前に、対象を、記録の VPC に属する endpoint の中から service と型でただ1つずつに決め、どちらも、この run の
// tag の対を持ち、available で、関連付けが宣言どおりであることと、足す予備の subnet と Route Table が、この run の複製で、
// 足せる AZ に在ること（requireSpares）を確かめる。1つでも欠ければ、書き込まずに replica.ErrPrecondition にする
// （ADR-0702 決定26）。1つ目の書き込みが通らなければ、2つ目を打たない。
func inject(s *replica.Stage, sleep func(time.Duration), files fileOps) error {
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

	if !okI || !okG || !owned(iface.Tags, s.Args.Run) || !owned(gw.Tags, s.Args.Run) ||
		len(associationFaults(iface, declared(rec, injectService))) > 0 || len(associationFaults(gw, declared(rec, gatewayService))) > 0 {
		return xerrors.Wrap(replica.ErrPrecondition, "書き込みの対象の endpoint を、この run の宣言どおりの複製と確かめられない")
	}

	if err := requireSpares(aws, region, s.Args.Run, rec); err != nil {
		return err
	}

	tail := []string{"--region", region, "--output", "json"}

	for _, w := range []struct {
		service string
		args    []string
	}{
		{injectService, []string{
			"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", iface.ID, "--add-security-group-ids", rec.Outputs[outAppGroup],
			"--add-subnet-ids", rec.Outputs[outSubnetSpare], "--remove-subnet-ids", rec.Outputs[outSubnetC],
		}},
		{gatewayService, []string{
			"ec2", "modify-vpc-endpoint", "--vpc-endpoint-id", gw.ID,
			"--add-route-table-ids", rec.Outputs[outRouteTableSpare], "--remove-route-table-ids", rec.Outputs[outRouteTable],
		}},
	} {
		_, rej, err := replica.Try(aws, slices.Concat(w.args, tail)...)

		switch {
		case err != nil:
			return err
		case rej != nil:
			s.Report.Fail(w.service+" の endpoint の関連付けの書き換えの要求が、通らなかった", rej.Fields...)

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

		if recorded := writeTargets(s, files, targets{Run: s.Args.Run, Interface: gotI.ID, Gateway: gotG.ID}) == nil; !recorded {
			s.Report.Fail("関連付けを変えた endpoint の ID を、作業ディレクトリへ記録できなかった")

			return nil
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

// requireResult は、この run の段 step の結果が、accept のどれか（"0" など）であることを確かめます。結果が無いか、読めないか、
// accept のほかの値なら replica.ErrPrecondition にする —— 前の段がそこまで進んでいない複製に対する plan・apply・読み取りは、
// 判定にならない。
func requireResult(s *replica.Stage, step string, accept ...string) error {
	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, replica.ResultsDir, step))

	code, terminated := strings.CutSuffix(string(raw), "\n")
	if err != nil || !terminated || !slices.Contains(accept, code) {
		return xerrors.Wrap(replica.ErrPrecondition, step+" の結果が、この段の前提に合わない")
	}

	return nil
}

// targets は、oob-inject が関連付けを書き換えた、interface 型と gateway 型の endpoint の ID と、書いた run の名前。
type targets struct {
	Run       string `json:"run"`
	Interface string `json:"interface"`
	Gateway   string `json:"gateway"`
}

// writeTargets は、ids を、作業ディレクトリの targetsFile へ置き直します。同じ path の項目を files.Unlink で消してから、
// files.Create で排他に作る。unlink は directory を消さず、排他の作成は、unlink の後に置かれたものが在れば（symlink でも、
// その先へ）書かない。
//
// 消す前に、同じ path の項目の種類を files.Lstat で読み、在って、通常の file でも symlink でもなければ（directory・名前付きの
// pipe・socket・device）、消さない。この確かめは、pipe などを消さないための前置きで、確かめと unlink の間に
// 置き換わった pipe などは消しうる（作業ディレクトリを並行して書き換える者は居ない前提）。その場合も、unlink は directory を
// 消さず、排他の作成は symlink の先へ書かない。種類を読めないか、消さないか、消せないか、作れなければ replica.ErrPrecondition にする。
func writeTargets(s *replica.Stage, files fileOps, ids targets) error {
	raw, _ := json.Marshal(ids)
	path := filepath.Join(s.Args.Work, targetsFile)

	switch info, err := files.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return xerrors.Wrap(replica.ErrPrecondition, "書き換えた endpoint の ID の file の置き場に在るものの種類を読めない")
	case !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0:
		return xerrors.Wrap(replica.ErrPrecondition, "書き換えた endpoint の ID の file の置き場に、通常の file でも symlink でもないものが在る")
	}

	if err := files.Unlink(path); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "前の、書き換えた endpoint の ID の file を消せない")
	}

	if err := files.Create(path, raw); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "書き換えた endpoint の ID を、作業ディレクトリへ書けない")
	}

	return nil
}

// readTargets は、writeTargets が書いた ID を読みます。file が無いか読めないもの、JSON でないもの、同じ key の重なり、
// run の名前がこの run（-run）と違うもの、endpoint の ID の形でない値、2つが同じ値は replica.ErrPrecondition にする。
func readTargets(s *replica.Stage) (targets, error) {
	var ids targets

	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, targetsFile))
	if err != nil || json.Unmarshal(raw, &ids) != nil || replica.DuplicateKey(raw) || ids.Run == "" || ids.Run != s.Args.Run {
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
// 返します。JSON でないもの、同じ key の重なり（sameKeyTwice）、resource_changes が無いか空のもの、address か actions の
// 欠けた要素、型の違う欄、読む欄の名前と大文字小文字だけが違う key（miscased）は replica.ErrResponse にする。
func parsePlan(raw []byte) ([]change, error) {
	unreadable := func(reason string) ([]change, error) {
		return nil, xerrors.Wrap(replica.ErrResponse, "terraform show -json: "+reason)
	}
	// field は、欄 raw を dst に読みます。欄が無ければ、読まずに true を返す。
	field := func(raw json.RawMessage, dst any) bool {
		return len(raw) == 0 || json.Unmarshal(raw, dst) == nil
	}

	var (
		body  map[string]json.RawMessage
		elems []map[string]json.RawMessage
	)

	if json.Unmarshal(raw, &body) != nil || sameKeyTwice(raw) || !field(body["resource_changes"], &elems) || len(elems) == 0 {
		return unreadable("JSON でないか、同じ key が2回在るか、resource_changes が無いか、空")
	}

	if miscased(body, "resource_changes") {
		return unreadable("欄の名前と、大文字小文字だけが違う key が在る")
	}

	var changes []change

	for _, e := range elems {
		var (
			c         change
			previous  string
			inner     map[string]json.RawMessage
			importing any
		)

		if !field(e["address"], &c.Address) || !field(e["previous_address"], &previous) || !field(e["change"], &inner) {
			return unreadable("address か previous_address か change の型が違う")
		}

		if miscased(e, "address", "previous_address", "change") || miscased(inner, "actions", "importing", "before", "after", "after_unknown") {
			return unreadable("欄の名前と、大文字小文字だけが違う key が在る")
		}

		if !field(inner["actions"], &c.Actions) || !field(inner["importing"], &importing) ||
			!field(inner["before"], &c.Before) || !field(inner["after"], &c.After) || !field(inner["after_unknown"], &c.Unknown) {
			return unreadable("change の欄の型が違う")
		}

		if c.Address == "" || inner == nil || len(c.Actions) == 0 {
			return unreadable("address か actions がありません")
		}

		c.Carried = importing != nil || (previous != "" && previous != c.Address)

		if c.Carried || !slices.Equal(c.Actions, []string{"no-op"}) {
			changes = append(changes, c)
		}
	}

	return changes, nil
}

// miscased は、object m が、欄の名前 names のどれかと、字面は違うが、Unicode の大文字小文字の畳み込み（strings.EqualFold）で
// 同じになる key を持つかを返します。構造を表す欄にだけ使う —— terraform は欄の名前を小文字で出すので、違う字面は、
// 読み落とす欄を持つ壊れた出力と数える。
func miscased(m map[string]json.RawMessage, names ...string) bool {
	for key := range m {
		if slices.ContainsFunc(names, func(name string) bool { return key != name && strings.EqualFold(key, name) }) {
			return true
		}
	}

	return false
}

// sameKeyTwice は、JSON の値 raw のどこかの object が、字面の同じ key を2回持つかを返します。replica.DuplicateKey と違い、
// 大文字小文字を畳まない —— plan の中の tag の map は、Name と name を別の key として持てる。構文を確かめた、1つの JSON の
// 値に使う。
func sameKeyTwice(raw []byte) bool {
	type frame struct {
		keys    map[string]bool // 配列は nil
		wantKey bool
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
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

// planFaults は、plan の変更 changes が、「oob-inject が関連付けを書き換えた2つの endpoint（ids）の、帯域外に変えた関連付けを
// 宣言へ戻す in-place の update だけ」から外れる点を、固定の文で返します。合えば空。
//
// 次の順に確かめ、外れる点が在る段で、それだけを返す。
//
//  1. 変更はちょうど2つで、address は logs の interface 型と S3 の gateway 型の endpoint。
//  2. actions は update だけで、取り込みも移動も伴わない。
//  3. 2つの変更の前の id が、空でない文字列（違えば replica.ErrResponse）。
//  4. 変更の前後で値が違ってよい属性は、interface 型は interfaceAttrs、gateway 型は gatewayAttrs だけ（全体が apply の後に
//     決まる属性は比べず、一部が決まる属性は、決まっている部分を比べる。型が使わない関連付けの属性は、前後とも blank なら
//     同じと数える）。関連付けの3つの属性は、apply の後に決まる値を持たない。
//  5. 変更の前の id が ids と同じで、変更の後の3つの属性が宣言とちょうど同じ集合で、変更の前の3つの属性が oob-inject の
//     変えたとおり（injectedForm）。前後の関連付けの欄を読めなければ（planAssociation。型が使わない属性だけ、blank を空と
//     読む）replica.ErrResponse。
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
		c change
		// may は変えてよい属性、unused は型が使わない関連付けの属性。
		may, unused []string
		id          string
		from, to    association
	}{
		{iface, interfaceAttrs, gatewayAttrs, ids.Interface, fromI, declared(rec, injectService)},
		{gw, gatewayAttrs, interfaceAttrs, ids.Gateway, fromG, declared(rec, gatewayService)},
	}

	for _, p := range pairs {
		add(!slices.Equal(p.c.Actions, []string{"update"}), "in-place の update でない変更が在る")
		add(p.c.Carried, "取り込み（import）か移動（moved）を伴う変更が在る")
	}

	if len(faults) > 0 {
		return faults, nil
	}

	unreadable := xerrors.Wrap(replica.ErrResponse, "terraform show -json: endpoint の id か、関連付けの欄を読めない")
	got := make([]string, len(pairs))

	for i, p := range pairs {
		var id *string
		if json.Unmarshal(p.c.Before["id"], &id) != nil || id == nil || *id == "" {
			return nil, unreadable
		}

		got[i] = *id
	}

	for _, p := range pairs {
		for _, key := range associationAttrs {
			add(anyUnknown(p.c.Unknown[key]), "関連付けの属性に、apply の後に決まる値が在る")
		}

		for _, key := range slices.Sorted(maps.Keys(merged(p.c.Before, p.c.After))) {
			before, after := p.c.Before[key], p.c.After[key]
			kept := slices.Contains(p.may, key) || (slices.Contains(p.unused, key) && blank(before) && blank(after))

			add(!kept && !knownEqual(before, after, p.c.Unknown[key]), "戻す関連付けのほかの属性が変わる")
		}
	}

	if len(faults) > 0 {
		return faults, nil
	}

	same := func(a, b association) bool {
		return sameSet(a.Subnets, b.Subnets) && sameSet(a.Groups, b.Groups) && sameSet(a.Routes, b.Routes)
	}

	for i, p := range pairs {
		before, okB := planAssociation(p.c.Before, p.unused)
		after, okA := planAssociation(p.c.After, p.unused)

		if !okB || !okA {
			return nil, unreadable
		}

		add(got[i] != p.id, "変更の対象が、"+injectStep+" が書き込んだ endpoint でない")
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

// blank は、plan の属性の値 raw が、欄の欠けか、null か、空の配列かを返します。
func blank(raw json.RawMessage) bool {
	var list []json.RawMessage

	return len(raw) == 0 || (json.Unmarshal(raw, &list) == nil && len(list) == 0)
}

// planAssociation は、plan の変更の前か後の属性 attrs から、関連付けの3つの属性を読みます。unused の属性（その型の
// endpoint が使わず、provider が欠けか null で出しうる欄）は、blank なら空の集合と読む。ほかは idList で読み、どれか1つでも
// 読めなければ false を返す —— 証拠になる欄（変えた関連付け）は、空でも配列で在ることを求める。
func planAssociation(attrs map[string]json.RawMessage, unused []string) (association, bool) {
	read := func(key string) ([]string, bool) {
		if slices.Contains(unused, key) && blank(attrs[key]) {
			return []string{}, true
		}

		return idList(attrs[key])
	}

	subnets, okS := read("subnet_ids")
	groups, okG := read("security_group_ids")
	routes, okR := read("route_table_ids")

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

	if err := requireResult(s, injectStep, "0"); err != nil {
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

	if err := requireResult(s, injectStep, "0"); err != nil {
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

// oobVerify は、読んだ時点で、5つの endpoint が available で、関連付けが宣言とちょうど同じ集合であることを、aws の読み取りで
// 確かめます。この段の 0 が言うのは、そこまで —— 復元が行われた証拠は、oob-restore の結果の 0 が持つ。oob-restore の結果が
// 0 か 1 のときだけ読み、ほか（結果が無い・2）は、aws を起動せずに replica.ErrPrecondition にする。
func oobVerify(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	if err := requireResult(s, restoreStep, "0", "1"); err != nil {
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
