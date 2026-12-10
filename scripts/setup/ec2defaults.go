package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.15 手順5（ec2-defaults を付けた後に、メンバーアカウントの設定の値と管理主体を読む）の入口。
const (
	ec2ManagedByKey     = "ManagedBy"
	ec2ManagedByPolicy  = "declarative-policy"
	ec2ManagedByAccount = "account"
)

// ec2DefaultsRead は、policy の1つの属性の、アカウントの設定を読む EC2 の操作と、応答の中で値と ManagedBy を持つ object の key
// （空なら応答そのもの）。
type ec2DefaultsRead struct {
	operation, within string
}

// ec2DefaultsReads は、policy の属性から、その設定を読む操作への対応。応答の field の名前（値は ec2Items の key、管理主体は
// ManagedBy、IMDS は AccountLevel の中）と ManagedBy の値（account・declarative-policy）は、EC2 API Reference
// （GetSerialConsoleAccessStatus・GetImageBlockPublicAccessState・GetSnapshotBlockPublicAccessState・
// InstanceMetadataDefaultsResponse）の element を、CLI が出す PascalCase の名前で読むという仮説である。外れていれば、
// 読めない応答として止まる。
var ec2DefaultsReads = map[string]ec2DefaultsRead{
	"serial_console_access":        {operation: "get-serial-console-access-status"},
	"image_block_public_access":    {operation: "get-image-block-public-access-state"},
	"snapshot_block_public_access": {operation: "get-snapshot-block-public-access-state"},
	"instance_metadata_defaults":   {operation: "get-instance-metadata-defaults", within: "AccountLevel"},
}

// ec2DefaultsItem は、ec2-defaults が値を課す1つの項目の判定。policy は policy の字面の値、want は key に期待する JSON の値、
// known は key が取りうる JSON の値（policy が課しうる値と、既定を持たないことを表す値）。
type ec2DefaultsItem struct {
	path, key, policy, want string
	known                   []string
}

// ec2DefaultsGet は、1回の読み取りと、その応答で判定する項目。
type ec2DefaultsGet struct {
	read  ec2DefaultsRead
	items []ec2DefaultsItem
}

// planEc2Defaults は、期待値 want を、属性の名前の順の読み取りと、path の順の項目にする。期待値が1つも無いか、項目が ec2Items に
// 無いか、属性を読む操作が ec2DefaultsReads に無ければ errDeclShape（何も判定しないまま成功させない。ADR-0702 決定13）。
func planEc2Defaults(want map[string]ec2Expectation) ([]ec2DefaultsGet, error) {
	if len(want) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "ec2-defaults が値を課す項目が1つもありません")
	}

	byAttribute := map[string]*ec2DefaultsGet{}

	for _, p := range keysOf(want) {
		e := want[p]
		item, inTable := ec2Items[p]
		read, readable := ec2DefaultsReads[e.attribute]

		if !inTable || !readable || item.attribute != e.attribute {
			return nil, xerrors.Wrapf(errDeclShape, "ec2-defaults の %s（属性 %s）を読む EC2 の操作への対応がありません", p, e.attribute)
		}

		known := make([]string, 0, len(item.values))
		for _, v := range item.values {
			known = append(known, v)
		}

		if item.unsetValue != "" {
			known = append(known, item.unsetValue)
		}

		slices.Sort(known)

		if byAttribute[e.attribute] == nil {
			byAttribute[e.attribute] = &ec2DefaultsGet{read: read}
		}

		get := byAttribute[e.attribute]
		get.items = append(get.items, ec2DefaultsItem{path: p, key: e.key, policy: ec2PolicyValue(p, e), want: e.value, known: known})
	}

	out := make([]ec2DefaultsGet, 0, len(byAttribute))
	for _, attribute := range keysOf(byAttribute) {
		out = append(out, *byAttribute[attribute])
	}

	return out, nil
}

// ec2DefaultsState は、1回の読み取りの応答のうち、値を持つ object と、その ManagedBy。
type ec2DefaultsState struct {
	values    map[string]json.RawMessage
	managedBy string
}

// readEc2DefaultsState は、region で read の操作を起動し、値を持つ object と ManagedBy を返す。値を持つ object が無いか object で
// ないとき、ManagedBy が無いか文字列でないか、account・declarative-policy のどちらでもないときは errAWSResponse。
func readEc2DefaultsState(c *client, region string, read ec2DefaultsRead) (ec2DefaultsState, error) {
	what := "ec2 " + read.operation + "（" + region + "）"

	var values map[string]json.RawMessage

	if err := c.readIn(region, &values, "ec2", read.operation); err != nil {
		return ec2DefaultsState{}, quietAWS(what, err)
	}

	if read.within != "" {
		var inner map[string]json.RawMessage

		raw, ok := values[read.within]
		if !ok || json.Unmarshal(raw, &inner) != nil || inner == nil {
			return ec2DefaultsState{}, xerrors.Wrap(errAWSResponse, what+": "+read.within+" が無いか、object ではありません")
		}

		values = inner
	}

	var managedBy *string

	raw, ok := values[ec2ManagedByKey]
	if !ok || json.Unmarshal(raw, &managedBy) != nil || managedBy == nil {
		return ec2DefaultsState{}, xerrors.Wrap(errAWSResponse, what+": "+ec2ManagedByKey+" が無いか、文字列ではありません")
	}

	if *managedBy != ec2ManagedByPolicy && *managedBy != ec2ManagedByAccount {
		return ec2DefaultsState{}, xerrors.Wrap(errAWSResponse, what+": "+ec2ManagedByKey+" の値 "+strconv.Quote(*managedBy)+" は、"+
			ec2ManagedByAccount+"・"+ec2ManagedByPolicy+" のどちらでもありません")
	}

	return ec2DefaultsState{values: values, managedBy: *managedBy}, nil
}

// judgeEc2DefaultsItem は、region の state が、item の値と等しく（JSON の値として、型を含めて）、declarative policy の管理で
// あるかと、その行。item の key が無いか、値が known のどれでもなければ（null と型の違いを含む）、値の違いと取り違えないよう
// errAWSResponse。
func judgeEc2DefaultsItem(region string, item ec2DefaultsItem, state ec2DefaultsState) (bool, string, error) {
	got, ok := state.values[item.key]
	if !ok {
		return false, "", xerrors.Wrapf(errAWSResponse, "%s の %s: 応答に %s がありません", region, item.path, item.key)
	}

	if !slices.ContainsFunc(item.known, func(v string) bool { return ec2SameJSON([]byte(v), got) }) {
		return false, "", xerrors.Wrapf(errAWSResponse, "%s の %s: %s の値 %s は、取りうる値（%s）のどれでもありません",
			region, item.path, item.key, got, strings.Join(item.known, "・"))
	}

	same := ec2SameJSON([]byte(item.want), got) && state.managedBy == ec2ManagedByPolicy

	return same, fmt.Sprintf("%s %s = %s: 値 %s（期待 %s）、%s %s（期待 %s）",
		region, item.path, item.policy, got, item.want, ec2ManagedByKey, state.managedBy, ec2ManagedByPolicy), nil
}

// checkEc2Defaults は、3.15 手順5: -env のメンバーアカウントの、使えるリージョンのうち使うリージョンで、ec2-defaults が値を課す項目の
// それぞれが、課した値であり declarative policy の管理であることを確かめる。値の違いと account の管理は ❌ にして残りも
// 判定し、読み取りが拒まれるか応答を読めなければ、範囲を縮めずにエラーで止める。課す項目か読むリージョンが1つも無ければ、
// 何も判定しないのでエラーにする。使うリージョンの外は読まずに名指して出す（checkEc2Impact と同じ）。
func checkEc2Defaults(o options, c *client, w io.Writer, org organization) error {
	policy, err := readEc2Policy(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	want, err := ec2ExpectationsOf(policy)
	if err != nil {
		return err
	}

	gets, err := planEc2Defaults(want)
	if err != nil {
		return err
	}

	name, err := requireEc2ImpactAccount(o, c, w, org)
	if err != nil {
		return err
	}

	regions, err := ec2UsableRegions(c)
	if err != nil {
		return err
	}

	if len(regions) == 0 {
		return xerrors.Wrap(errAWSResponse, "ec2 describe-regions: 使えるリージョンが1つもありません")
	}

	if len(slices.Compact(slices.Clone(regions))) != len(regions) {
		return xerrors.Wrap(errAWSResponse, "ec2 describe-regions: 同じ名前のリージョンが2つ以上在ります")
	}

	r := newReport(w, "env "+o.env+" のアカウントの、ec2-defaults が課す値と管理主体（3.15 手順5）")
	r.check(true, "資格情報のアカウントが、組織の "+name+" と同じ ID である")
	r.check(true, fmt.Sprintf("使えるリージョンを読んだ（%d: %s）", len(regions), strings.Join(regions, "・")))

	regions, skipped := splitEc2Regions(o.region, regions)
	printEc2Skipped(w, skipped, ec2SkippedValues)

	if len(regions) == 0 {
		return xerrors.Wrap(errAWSResponse, "ec2 describe-regions: 使えるリージョンに、読む使うリージョン（"+o.region+" と us-east-1）が1つもありません")
	}

	fmt.Fprintln(w, "# 判定しない項目（ec2-defaults が値を課さない）")

	for _, p := range keysOf(policy) {
		if _, imposed := want[p]; !imposed {
			fmt.Fprintf(w, "  %s = %s\n", p, policy[p])
		}
	}

	judged, ngs := 0, 0

	for _, region := range regions {
		for _, get := range gets {
			state, err := readEc2DefaultsState(c, region, get.read)
			if err != nil {
				return err
			}

			for _, item := range get.items {
				same, line, err := judgeEc2DefaultsItem(region, item, state)
				if err != nil {
					return err
				}

				r.check(same, line)

				judged++

				if !same {
					ngs++
				}
			}
		}
	}

	fmt.Fprintf(w, "# 判定した組: %d（リージョン %d × 課す項目 %d）、❌ %d\n", judged, len(regions), len(want), ngs)

	return r.result()
}
