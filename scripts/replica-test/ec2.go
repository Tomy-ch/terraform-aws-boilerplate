package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// vpcKind は、所属で列挙する種類（replica.Kind.Member）の所属先の種類の公開の語。
const vpcKind = "vpc"

// errUnrecorded は、ID で見分ける種類を宣言する usecase の run に apply の記録が無く、記録の ID と比べられないことを表します。
var errUnrecorded = xerrors.New("❌ apply の記録が無いので、ID で見分ける種類を判定できません")

// ec2Call は、ID で見分ける種類の、ec2 の describe の操作・aws CLI が失敗の文に書くその操作の名前・応答の list の欄・ID の欄・
// ID を名指す引数と、名指した資源が無いときの error の code。
type ec2Call struct {
	op, operation, list, id, flag string
	notFound                      []string
}

var ec2Calls = map[string]ec2Call{
	vpcKind: {"describe-vpcs", "DescribeVpcs", "Vpcs", "VpcId", "--vpc-ids", []string{"InvalidVpcID.NotFound"}},
	"subnet": {
		"describe-subnets", "DescribeSubnets", "Subnets", "SubnetId", "--subnet-ids",
		[]string{"InvalidSubnetID.NotFound", "InvalidSubnetId.NotFound"},
	},
	"route-table": {
		"describe-route-tables", "DescribeRouteTables", "RouteTables", "RouteTableId", "--route-table-ids",
		[]string{"InvalidRouteTableID.NotFound"},
	},
	"security-group": {
		"describe-security-groups", "DescribeSecurityGroups", "SecurityGroups", "GroupId", "--group-ids",
		[]string{"InvalidGroup.NotFound"},
	},
	"vpc-endpoint": {
		"describe-vpc-endpoints", "DescribeVpcEndpoints", "VpcEndpoints", "VpcEndpointId", "--vpc-endpoint-ids",
		[]string{"InvalidVpcEndpointId.NotFound", "InvalidVpcEndpoint.NotFound"},
	},
}

type ec2Item struct {
	id   string
	vpc  string // 属する VPC の ID（VPC は自身の ID）
	tags map[string]string
	// state は、VPC endpoint の状態。ほかの種類は空。
	state string
	// implicit は、VPC が一緒に作るもの（名前が default の Security Group と、main の関連付けを持つ Route Table）。
	implicit bool
}

// idKinds は、宣言した種類のうち ID で見分けるもの（replica.ByTaggedID・replica.ByMembership）を、種類の表の順（VPC が先）で
// 返します。
func idKinds(d declaration) []replica.Kind {
	var out []replica.Kind

	for _, k := range replica.Kinds() {
		if _, ok := d.Kinds[k.Name]; ok && (k.Identity == replica.ByTaggedID || k.Identity == replica.ByMembership) {
			out = append(out, k)
		}
	}

	return out
}

// parseEC2 は、種類 k の describe の応答を読みます。どの object でも同じ key の重なり（replica.DuplicateKey）、list の欄が
// 無いか null、続きの頁の欄（在って null のものも）、ID・VpcId の
// 欠けと形の外、同じ ID の重なり、Tags の key か値の欠けと同じ key の重なり、Security Group の GroupName の欠け、Route Table の
// 関連付けの Main の欠け、VPC endpoint の State の欠けは replica.ErrResponse にする。Tags の欄が無い資源は tag を持たない。
func parseEC2(raw []byte, k replica.Kind) ([]ec2Item, error) {
	call := ec2Calls[k.Name]
	unreadable := func(reason string) ([]ec2Item, error) {
		return nil, xerrors.Wrap(replica.ErrResponse, "ec2 "+call.op+": "+reason)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return unreadable("JSON でない")
	}

	if replica.DuplicateKey(raw) {
		return unreadable("同じ object に、同じ key が2回在る")
	}

	if truncated(body, true) {
		return unreadable("続きの頁が在るか、頁の欄を読めない")
	}

	var elements []map[string]json.RawMessage
	if err := json.Unmarshal(body[call.list], &elements); err != nil || elements == nil {
		return unreadable(call.list + " がありません")
	}

	vpc, _ := replica.LookupKind(vpcKind)
	items := make([]ec2Item, 0, len(elements))
	seen := map[string]bool{}

	for _, e := range elements {
		it := ec2Item{}

		var ok bool
		if it.id, ok = stringField(e, call.id); !ok || !k.IDPattern().MatchString(it.id) || seen[it.id] {
			return unreadable(call.id + " が無いか、形の外か、重なっている")
		}

		seen[it.id] = true

		if it.vpc, ok = stringField(e, "VpcId"); !ok || !vpc.IDPattern().MatchString(it.vpc) {
			return unreadable("VpcId が無いか、形の外")
		}

		if it.tags, ok = ec2Tags(e["Tags"]); !ok {
			return unreadable("Tags を読めないか、key か値の欠けた tag か、同じ key の tag が在る")
		}

		switch k.Name {
		case "security-group":
			name, ok := stringField(e, "GroupName")
			if !ok {
				return unreadable("GroupName がありません")
			}

			it.implicit = name == "default"
		case "route-table":
			if it.implicit, ok = mainAssociation(e["Associations"]); !ok {
				return unreadable("Associations を読めないか、Main がありません")
			}
		case "vpc-endpoint":
			if it.state, ok = stringField(e, "State"); !ok {
				return unreadable("State がありません")
			}
		}

		items = append(items, it)
	}

	return items, nil
}

// stringField は、要素 e の欄 name の、空でない文字列の値を返します。欄が無いか、文字列でないか、空なら false。
func stringField(e map[string]json.RawMessage, name string) (string, bool) {
	var s *string
	if err := json.Unmarshal(e[name], &s); err != nil || s == nil || *s == "" {
		return "", false
	}

	return *s, true
}

// ec2Tags は、要素の Tags の欄を key から値への map に読みます。欄が無ければ空の map。欄が配列でないか（null も）、key か値の
// 欠けた要素か、同じ key の重なりが在れば false。
func ec2Tags(raw json.RawMessage) (map[string]string, bool) {
	tags := map[string]string{}
	if len(raw) == 0 {
		return tags, true
	}

	var list []struct {
		Key   *string `json:"Key"`
		Value *string `json:"Value"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, false
	}

	for _, t := range list {
		if t.Key == nil || t.Value == nil {
			return nil, false
		}

		if _, dup := tags[*t.Key]; dup {
			return nil, false
		}

		tags[*t.Key] = *t.Value
	}

	return tags, true
}

// mainAssociation は、Route Table の Associations の欄に、Main が true の関連付けが在るかを返します。欄が無ければ無い。欄が
// 配列でないか（null も）、Main の無い要素が在れば、2つ目の値が false。
func mainAssociation(raw json.RawMessage) (bool, bool) {
	if len(raw) == 0 {
		return false, true
	}

	var list []struct {
		Main *bool `json:"Main"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return false, false
	}

	main := false

	for _, a := range list {
		if a.Main == nil {
			return false, false
		}

		main = main || *a.Main
	}

	return main, true
}

// listTagged は、region の種類 k の資源のうち、usecase の tag が usecase のものを、run を問わずに列挙します（tag の列挙）。
// 応答の要素が、その usecase の tag を持たなければ replica.ErrResponse にする（filter が効いていない応答を読まない）。
func listTagged(aws replica.AWSFunc, k replica.Kind, usecase, region string) ([]ec2Item, error) {
	call := ec2Calls[k.Name]

	raw, err := aws("ec2", call.op, "--filters", "Name=tag:"+replica.UsecaseTagKey+",Values="+usecase, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	items, err := parseEC2(raw, k)
	if err != nil {
		return nil, err
	}

	for _, it := range items {
		if it.tags[replica.UsecaseTagKey] != usecase {
			return nil, xerrors.Wrap(replica.ErrResponse, "ec2 "+call.op+": usecase の tag を持たない資源が、tag の列挙に在る")
		}
	}

	return items, nil
}

// listMembers は、region の種類 k の資源のうち、vpcs の VPC に属するものを、VPC ごとに1回の要求で列挙します（所属の列挙）。
// vpcs が空なら aws を起動しない —— filter を落とした describe は、アカウントの全部を返す。VPC の ID が形の外か、応答の要素の
// VpcId が問い合わせた VPC と違うか、同じ ID が2つの VPC の応答に在れば replica.ErrResponse にする。
func listMembers(aws replica.AWSFunc, k replica.Kind, vpcs []string, region string) ([]ec2Item, error) {
	call := ec2Calls[k.Name]
	vpc, _ := replica.LookupKind(vpcKind)

	var members []ec2Item

	for _, id := range vpcs {
		if !vpc.IDPattern().MatchString(id) {
			return nil, xerrors.Wrap(replica.ErrResponse, "ec2 "+call.op+": 所属の入力が VPC の ID の形でない")
		}

		raw, err := aws("ec2", call.op, "--filters", "Name=vpc-id,Values="+id, "--region", region, "--output", "json")
		if err != nil {
			return nil, err
		}

		items, err := parseEC2(raw, k)
		if err != nil {
			return nil, err
		}

		for _, it := range items {
			if it.vpc != id || slices.ContainsFunc(members, func(m ec2Item) bool { return m.id == it.id }) {
				return nil, xerrors.Wrap(replica.ErrResponse, "ec2 "+call.op+": 問い合わせた VPC に属さない資源か、同じ ID の資源が、所属の列挙に在る")
			}

			members = append(members, it)
		}
	}

	return members, nil
}

// readByID は、region の種類 k の資源を ID で名指して読みます。資源が無い（その種類の describe の操作が、その種類の NotFound の
// code で拒まれた）なら false を返す。ほかの拒否（code が NotFound でも、操作の名前が違うものを含む）と aws の失敗はそのまま
// 返し、成功した応答が、名指した ID の資源のちょうど1つでなければ replica.ErrResponse にする（空の成功を「無い」と読まない）。
func readByID(aws replica.AWSFunc, k replica.Kind, id, region string) (ec2Item, bool, error) {
	call := ec2Calls[k.Name]

	raw, err := aws("ec2", call.op, call.flag, id, "--region", region, "--output", "json")

	var ae *replica.AWSError
	if errors.As(err, &ae) && slices.Contains(call.notFound, replica.Field(ae.Fields, "code")) && replica.Field(ae.Fields, "operation") == call.operation {
		return ec2Item{}, false, nil
	}

	if err != nil {
		return ec2Item{}, false, err
	}

	items, err := parseEC2(raw, k)
	if err != nil {
		return ec2Item{}, false, err
	}

	if len(items) != 1 || items[0].id != id {
		return ec2Item{}, false, xerrors.Wrap(replica.ErrResponse, "ec2 "+call.op+": 名指した ID の資源のちょうど1つを返していない")
	}

	return items[0], true, nil
}

// memberVPCs は、tag の列挙で見つけた VPC から、所属の列挙の入力にする VPC の ID を選ぶ関数を返します。記録 rec が在れば
// 記録の VPC（tag の列挙に依らない）、無ければ run の tag が run の VPC、run も空なら tag の列挙の VPC の全部。
func memberVPCs(rec *replica.Record, run string) func(tagged []ec2Item) []string {
	return func(tagged []ec2Item) []string {
		if rec != nil {
			return rec.IDs(vpcKind)
		}

		var ids []string

		for _, it := range tagged {
			if run == "" || it.tags[replica.RunTagKey] == run {
				ids = append(ids, it.id)
			}
		}

		return ids
	}
}

// counted は、所属の列挙 members から、VPC が一緒に作るもの（ec2Item.implicit）のうち、recorded に ID の無いものを除いて
// 返します。記録に在るものは、fixture が作ったものとして数える。
func counted(members []ec2Item, recorded []string) []ec2Item {
	var out []ec2Item

	for _, it := range members {
		if !it.implicit || slices.Contains(recorded, it.id) {
			out = append(out, it)
		}
	}

	return out
}

func sortedIDs(items []ec2Item) []string {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.id)
	}

	slices.Sort(ids)

	return ids
}

func ofRun(items []ec2Item, run string) []ec2Item {
	var out []ec2Item

	for _, it := range items {
		if it.tags[replica.RunTagKey] == run {
			out = append(out, it)
		}
	}

	return out
}

// distinct は、lists の資源を、出てきた順で、同じ ID のものを1回だけにして返します。
func distinct(lists ...[]ec2Item) []ec2Item {
	var out []ec2Item

	for _, it := range slices.Concat(lists...) {
		if !slices.ContainsFunc(out, func(o ec2Item) bool { return o.id == it.id }) {
			out = append(out, it)
		}
	}

	return out
}

// checkPresentIDs は、apply の後に、ID で見分ける種類のこの run の資源が、記録 rec と同じ集合で見えることを確かめます（正の
// 対照）。記録の ID で見分ける種類は、tag の列挙でこの run の値を持つ ID の集合と、所属で列挙する種類なら記録の VPC の所属の
// 列挙の ID の集合（counted の後）が、どちらも記録の ID の集合と同じこと。所属で見分ける種類は、所属の列挙の ID の集合が tag の
// 列挙でこの run の値の ID の集合と同じで、数が宣言の count で、2つの列挙のどちらの要素も available であること。所属で
// 見分ける種類のうち通ったものの、見えた ID を種類ごとに返す。
func checkPresentIDs(r *replica.Report, d declaration, rec replica.Record, inv inventory, run string) map[string][]string {
	observed := map[string][]string{}

	for _, k := range idKinds(d) {
		own := ofRun(inv.tagged[k.Name], run)
		tagged := sortedIDs(own)

		if k.Identity == replica.ByTaggedID {
			recorded := slices.Sorted(slices.Values(rec.IDs(k.Name)))

			if slices.Equal(tagged, recorded) {
				r.OK("この run の tag を持つ資源の ID の集合が、記録の ID の集合と同じ", residueFields(k.Name, "", len(tagged))...)
			} else {
				r.Fail("この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う", residueFields(k.Name, "", len(tagged))...)
			}

			if !k.Member {
				continue
			}

			if members := sortedIDs(counted(inv.members[k.Name], recorded)); slices.Equal(members, recorded) {
				r.OK("記録の VPC に属する資源の ID の集合が、記録の ID の集合と同じ（VPC が一緒に作るものを除く）", residueFields(k.Name, "", len(members))...)
			} else {
				r.Fail("記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）", residueFields(k.Name, "", len(members))...)
			}

			continue
		}

		members := sortedIDs(inv.members[k.Name])

		// 同じ ID の状態が2つの列挙で食い違いうるので、ID をまとめる前の要素で見る。
		unavailable := map[string]bool{}

		for _, it := range slices.Concat(inv.members[k.Name], own) {
			if it.state != "available" {
				unavailable[it.id] = true
			}
		}

		switch {
		case !slices.Equal(members, tagged):
			r.Fail("記録の VPC に属する資源の ID の集合が、この run の tag を持つ資源の ID の集合と違う", residueFields(k.Name, "", len(members))...)
		case len(members) != d.Count(k.Name):
			r.Fail("記録の VPC に属する資源の数が宣言と違う", residueFields(k.Name, "", len(members))...)
		case len(unavailable) > 0:
			r.Fail("記録の VPC に属する資源に、available でないものが在る", residueFields(k.Name, "", len(unavailable))...)
		default:
			r.OK("記録の VPC に属する資源が、この run の tag を持つ資源と同じ集合で、宣言の数だけ在り、どれも available", residueFields(k.Name, "", len(members))...)

			observed[k.Name] = members
		}
	}

	return observed
}

// noteUnrecorded は、記録の無い run の正の対照で、ID で見分ける種類ごとに、tag の列挙でこの run の値を持つ資源の数を、判定で
// ない行として出します（記録の ID と比べられない）。
func noteUnrecorded(r *replica.Report, d declaration, inv inventory, run string) {
	for _, k := range idKinds(d) {
		r.Line("⚠️ apply の記録が無いので、この run の tag を持つ資源を、記録の ID と比べられない", residueFields(k.Name, "", len(ofRun(inv.tagged[k.Name], run))))
	}
}

// checkResidueIDs は、destroy の後に、ID で見分ける種類の資源が残っていないことを確かめます。種類ごとに、名指しの読み取りで
// 残っていた資源（named）、tag の列挙でこの run の値を持つ資源、所属の列挙の資源（counted の後）、過去の run の値の tag の資源、
// run の tag が複製の project の形に当たらない資源を、それぞれ余剰の行にする。VPC endpoint は、状態が deleted・deleting でも
// 残存に数え、数えたうちその2つの状態の件数を注記の行で出す。どれも 0 の種類は、proven（記録が在り、この run の正の対照が
// 通った）で、名指せた（unnamed に無い）ときだけ「残っていない」と数え、そうでなければ、その種類の公開の語を返す。記録が
// 在って名指せなかった種類は、余剰が見えていても、余剰の行を出したうえで、その種類の公開の語を返す。rec は記録で、無ければ
// nil（名指しの読み取りをしていない）。
func checkResidueIDs(r *replica.Report, d declaration, rec *replica.Record, inv inventory, named map[string][]ec2Item, unnamed []string, run string, proven bool) []string {
	pattern := d.RunPattern()

	var unproven []string

	for _, k := range idKinds(d) {
		var recorded []string
		if rec != nil {
			recorded = rec.IDs(k.Name)
		}

		var own, past, unparsed []ec2Item

		for _, it := range inv.tagged[k.Name] {
			switch v := it.tags[replica.RunTagKey]; {
			case v == run:
				own = append(own, it)
			case pattern.MatchString(v):
				past = append(past, it)
			default:
				unparsed = append(unparsed, it)
			}
		}

		members := counted(inv.members[k.Name], recorded)

		for _, c := range []struct {
			text  string
			items []ec2Item
		}{
			{"余剰: ID を名指した資源（記録の ID か、正の対照が見た ID）が destroy の後に残っている", named[k.Name]},
			{"余剰: この run の tag を持つ資源が destroy の後に残っている", own},
			{"余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）", members},
			{"余剰: 過去の run の tag を持つ資源が残っている", past},
			{"余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない資源", unparsed},
		} {
			if len(c.items) > 0 {
				r.Fail(c.text, residueFields(k.Name, "", len(c.items))...)
			}
		}

		remaining := distinct(named[k.Name], own, members, past, unparsed)

		if k.Identity == replica.ByMembership && len(remaining) > 0 {
			gone := 0

			for _, it := range remaining {
				if it.state == "deleted" || it.state == "deleting" {
					gone++
				}
			}

			r.Line("⚠️ 残っている資源のうち、状態が deleted か deleting のもの（残存に数えている）", residueFields(k.Name, "", gone))
		}

		if len(remaining) > 0 {
			// 名指せなかった種類は、見えた余剰のほかに残っていないことを言えない。
			if rec != nil && slices.Contains(unnamed, k.Name) {
				r.Line("⚠️ 正の対照が見た ID の一覧が無いので、ID を名指して読んでいない（見えた余剰のほかを判定できない）",
					[]publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: k.Name}})

				unproven = append(unproven, k.Name)
			}

			continue
		}

		switch {
		case rec == nil:
			r.Line("⚠️ apply の記録が無いので、空の列挙を「残っていない」と数えない", residueFields(k.Name, "", 0))

			unproven = append(unproven, k.Name)
		case !proven || slices.Contains(unnamed, k.Name):
			r.Line("⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない", residueFields(k.Name, "", 0))

			unproven = append(unproven, k.Name)
		default:
			r.OK("名指しの読み取り・run の tag・VPC の所属のどれにも残っていない", residueFields(k.Name, "", 0)...)
		}
	}

	return unproven
}

// observedFile は、正の対照が書く、所属で見分ける種類の見えた ID の一覧（replica.ObservedFile）の形。
type observedFile struct {
	Project   string              `json:"project"`
	Resources map[string][]string `json:"resources"`
}

// writeObserved は、正の対照が見た、所属で見分ける種類の ID の一覧 seen を、作業ディレクトリの replica.ObservedFile（所有者
// だけが読み書きできる）へ書きます。宣言がその種類を持たなければ書かない。書く前に、同じ path に在るものを消す —— 在る file へ
// 書くと、その権限と、symlink ならその先を引き継ぐ。消せないか、書けなければ replica.ErrPrecondition。
func (j *job) writeObserved(seen map[string][]string) error {
	if len(seen) == 0 {
		return nil
	}

	raw, err := json.MarshalIndent(observedFile{Project: j.o.run, Resources: seen}, "", "  ")
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "正の対照が見た ID の一覧を組めません")
	}

	path := filepath.Join(j.o.work, replica.ObservedFile)
	if err := j.d.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(replica.ErrPrecondition, "前の、正の対照が見た ID の一覧を消せません")
	}

	if err := j.d.writeFile(path, append(raw, '\n'), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "正の対照が見た ID の一覧を書けません")
	}

	return nil
}

// readObserved は、正の対照が書いた ID の一覧を読みます。一覧が無ければ false を返す。読めないか、知らない欄・2つ目の値・
// 同じ object の同じ key の重なり（replica.DuplicateKey）が在るか、project が -run と違うか、種類の集合が宣言の所属で見分ける種類とちょうど同じでないか、ID の数が宣言の count と違うか、
// ID が種類の形の外か重なれば replica.ErrPrecondition にする。
func (j *job) readObserved() (map[string][]string, bool, error) {
	raw, err := j.d.readFile(filepath.Join(j.o.work, replica.ObservedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}

	unreadable := xerrors.Wrap(replica.ErrPrecondition, "正の対照が見た ID の一覧を読めません")
	if err != nil {
		return nil, false, unreadable
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var file observedFile
	if err := dec.Decode(&file); err != nil || file.Project != j.o.run {
		return nil, false, unreadable
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, false, unreadable
	}

	if replica.DuplicateKey(raw) {
		return nil, false, unreadable
	}

	want := 0

	for _, k := range idKinds(j.decl) {
		if k.Identity != replica.ByMembership {
			continue
		}

		want++

		ids := file.Resources[k.Name]
		if len(ids) != j.decl.Count(k.Name) || len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
			return nil, false, unreadable
		}

		for _, id := range ids {
			if !k.IDPattern().MatchString(id) {
				return nil, false, unreadable
			}
		}
	}

	if len(file.Resources) != want {
		return nil, false, unreadable
	}

	return file.Resources, true, nil
}

// readNamed は、記録の ID（記録の ID で見分ける種類）と、正の対照が見た ID（所属で見分ける種類。observed）を、1つずつ名指して
// 読み、残っていた資源を種類ごとに返します。observed が nil（一覧が無い）なら、所属で見分ける種類は名指さず、その種類の公開の
// 語を2つ目の値で返す。
func (j *job) readNamed(rec replica.Record, observed map[string][]string) (map[string][]ec2Item, []string, error) {
	named := map[string][]ec2Item{}

	var unnamed []string

	for _, k := range idKinds(j.decl) {
		ids := rec.IDs(k.Name)

		if k.Identity == replica.ByMembership {
			if observed == nil {
				unnamed = append(unnamed, k.Name)

				continue
			}

			ids = observed[k.Name]
		}

		for _, id := range ids {
			it, found, err := readByID(j.d.aws, k, id, j.o.region)
			if err != nil {
				return nil, nil, err
			}

			if found {
				named[k.Name] = append(named[k.Name], it)
			}
		}
	}

	return named, unnamed, nil
}
