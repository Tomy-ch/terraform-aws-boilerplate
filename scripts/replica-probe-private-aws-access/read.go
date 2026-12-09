package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var partitionPattern = regexp.MustCompile(`^aws(?:-[a-z]+)*$`)

// describe は、aws の読み取りを args で起動し、応答の list の欄の要素を返します。JSON でない応答、同じ key の重なり、
// 続きの頁（NextToken の欄が在る）、list の欄が無いか null、要素が 0 件は replica.ErrResponse にする —— どの読み取りも、
// この run の複製が在る前提で呼ぶので、空を「無い」と読まない。aws の失敗はそのまま返す。2つ目の値は応答の全部の欄。
func describe[T any](aws replica.AWSFunc, list string, args ...string) ([]T, map[string]json.RawMessage, error) {
	call := strings.Join(args[:2], " ")

	raw, err := aws(args...)
	if err != nil {
		return nil, nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || replica.DuplicateKey(raw) {
		return nil, nil, xerrors.Wrap(replica.ErrResponse, call+": JSON でないか、同じ key が2回在る")
	}

	if _, more := body["NextToken"]; more {
		return nil, nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在る")
	}

	var items []T
	if err := json.Unmarshal(body[list], &items); err != nil || len(items) == 0 {
		return nil, nil, xerrors.Wrap(replica.ErrResponse, call+": "+list+" が無いか、空")
	}

	return items, body, nil
}

type rawTag struct {
	Key   *string `json:"Key"`
	Value *string `json:"Value"`
}

// tagMap は、tag の list を map にします。key か値の欠けた tag と、同じ key の重なりが在れば false を返す。
func tagMap(tags []rawTag) (map[string]string, bool) {
	m := map[string]string{}

	for _, t := range tags {
		if t.Key == nil || t.Value == nil {
			return nil, false
		}

		if _, dup := m[*t.Key]; dup {
			return nil, false
		}

		m[*t.Key] = *t.Value
	}

	return m, true
}

// idPattern は、種類 kind の ID の形を返します。
func idPattern(kind string) *regexp.Regexp {
	k, _ := replica.LookupKind(kind)

	return k.IDPattern()
}

// endpoint は、describe-vpc-endpoints の1つの要素のうち、段が読むもの。
type endpoint struct {
	ID, Service, Type, State string
	PrivateDNS               bool
	Subnets, Groups, Routes  []string
	// Policy は PolicyDocument の文字列。欄が無ければ空。
	Policy string
	Tags   map[string]string
}

// readEndpoints は、VPC vpc に属する endpoint を読みます。describe の退化に加えて、要素の VpcEndpointId（形と重なり）・
// ServiceName・VpcEndpointType・State の欠け、VpcId が vpc と違う要素、PrivateDnsEnabled・SubnetIds・Groups・RouteTableIds の
// 欄の欠け（空の配列は欠けでない）、Groups の要素の GroupId の欠け、読めない Tags は replica.ErrResponse にする。
func readEndpoints(aws replica.AWSFunc, region, vpc string) ([]endpoint, error) {
	items, _, err := describe[struct {
		ID         string    `json:"VpcEndpointId"`
		VPC        string    `json:"VpcId"`
		Service    string    `json:"ServiceName"`
		Type       string    `json:"VpcEndpointType"`
		State      string    `json:"State"`
		PrivateDNS *bool     `json:"PrivateDnsEnabled"`
		Subnets    *[]string `json:"SubnetIds"`
		Routes     *[]string `json:"RouteTableIds"`
		Groups     *[]struct {
			ID string `json:"GroupId"`
		} `json:"Groups"`
		Policy string   `json:"PolicyDocument"`
		Tags   []rawTag `json:"Tags"`
	}](aws, "VpcEndpoints", "ec2", "describe-vpc-endpoints", "--filters", "Name=vpc-id,Values="+vpc, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	unreadable := func(reason string) ([]endpoint, error) {
		return nil, xerrors.Wrap(replica.ErrResponse, "ec2 describe-vpc-endpoints: "+reason)
	}

	pattern := idPattern("vpc-endpoint")
	seen := map[string]bool{}
	eps := make([]endpoint, 0, len(items))

	for _, it := range items {
		switch {
		case !pattern.MatchString(it.ID) || seen[it.ID]:
			return unreadable("VpcEndpointId が無いか、形の外か、重なっている")
		case it.VPC != vpc:
			return unreadable("VpcId が、filter に使った VPC と違う")
		case it.Service == "" || it.Type == "" || it.State == "":
			return unreadable("ServiceName か VpcEndpointType か State がありません")
		case it.PrivateDNS == nil || it.Subnets == nil || it.Routes == nil || it.Groups == nil:
			return unreadable("PrivateDnsEnabled か SubnetIds か RouteTableIds か Groups がありません")
		}

		seen[it.ID] = true

		ep := endpoint{
			ID: it.ID, Service: it.Service, Type: it.Type, State: it.State, PrivateDNS: *it.PrivateDNS,
			Subnets: *it.Subnets, Routes: *it.Routes, Policy: it.Policy, Groups: []string{},
		}

		for _, g := range *it.Groups {
			ep.Groups = append(ep.Groups, g.ID)
		}

		if slices.Contains(slices.Concat(ep.Subnets, ep.Routes, ep.Groups), "") {
			return unreadable("SubnetIds か RouteTableIds か Groups に、ID の欠けた要素が在る")
		}

		var ok bool
		if ep.Tags, ok = tagMap(it.Tags); !ok {
			return unreadable("key か値の欠けた tag か、同じ key の tag が在る")
		}

		eps = append(eps, ep)
	}

	return eps, nil
}

// rule は、describe-security-group-rules の1つの要素のうち、段が読むもの。
type rule struct {
	Egress   bool
	Protocol string
	// From と To は port。欄が無ければ -1。
	From, To int
	// Source は、参照先の Security Group の ID。無ければ空。
	Source string
	// Open は、CIDR か prefix list を持つ規則か。
	Open bool
}

// readRules は、Security Group group の規則を読みます。describe の退化に加えて、要素の SecurityGroupRuleId の欠けと重なり、
// GroupId が group と違う要素、IsEgress の欄の欠けは replica.ErrResponse にする。
func readRules(aws replica.AWSFunc, region, group string) ([]rule, error) {
	items, _, err := describe[struct {
		ID         string `json:"SecurityGroupRuleId"`
		Group      string `json:"GroupId"`
		Egress     *bool  `json:"IsEgress"`
		Protocol   string `json:"IpProtocol"`
		From       *int   `json:"FromPort"`
		To         *int   `json:"ToPort"`
		CIDR4      string `json:"CidrIpv4"`
		CIDR6      string `json:"CidrIpv6"`
		PrefixList string `json:"PrefixListId"`
		Referenced *struct {
			ID string `json:"GroupId"`
		} `json:"ReferencedGroupInfo"`
	}](aws, "SecurityGroupRules", "ec2", "describe-security-group-rules", "--filters", "Name=group-id,Values="+group, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	rules := make([]rule, 0, len(items))

	for _, it := range items {
		if it.ID == "" || seen[it.ID] || it.Group != group || it.Egress == nil {
			return nil, xerrors.Wrap(replica.ErrResponse, "ec2 describe-security-group-rules: SecurityGroupRuleId か IsEgress が無いか、GroupId が filter と違う")
		}

		seen[it.ID] = true

		r := rule{Egress: *it.Egress, Protocol: it.Protocol, From: -1, To: -1, Open: it.CIDR4 != "" || it.CIDR6 != "" || it.PrefixList != ""}

		if it.From != nil {
			r.From = *it.From
		}

		if it.To != nil {
			r.To = *it.To
		}

		if it.Referenced != nil {
			r.Source = it.Referenced.ID
		}

		rules = append(rules, r)
	}

	return rules, nil
}

// metricAlarm は、describe-alarms の MetricAlarms の1つの要素のうち、段が読むもの。
type metricAlarm struct {
	Name, Namespace, Metric string
	Dimensions              map[string]string
	// Enabled は ActionsEnabled（状態が変わったときに action を実行するか）。
	Enabled bool
	// Actions は、ALARM・OK・INSUFFICIENT_DATA の順の、状態ごとの action の ARN。
	Actions [3][]string
}

// readAlarms は、名前が names の alarm を読み、composite の alarm が応答に在るかを2つ目の値で返します。describe の退化に
// 加えて、AlarmName が names に無いか重なる要素、Dimensions・ActionsEnabled・3つの action の欄の欠け、名前か値の欠けた次元と
// 同じ名前の次元、null か配列でない CompositeAlarms（欄の欠けと空の配列は、composite の alarm が無いと読む）は
// replica.ErrResponse にする。1件以上で names より少ない件数は、ここでは落とさない（呼び手が数える）。
func readAlarms(aws replica.AWSFunc, region string, names []string) ([]metricAlarm, bool, error) {
	args := slices.Concat([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, names, []string{"--alarm-types", "MetricAlarm", "--region", region, "--output", "json"})

	items, body, err := describe[struct {
		Name       string `json:"AlarmName"`
		Namespace  string `json:"Namespace"`
		Metric     string `json:"MetricName"`
		Dimensions *[]struct {
			Name  *string `json:"Name"`
			Value *string `json:"Value"`
		} `json:"Dimensions"`
		Enabled      *bool     `json:"ActionsEnabled"`
		Alarm        *[]string `json:"AlarmActions"`
		OK           *[]string `json:"OKActions"`
		Insufficient *[]string `json:"InsufficientDataActions"`
	}](aws, "MetricAlarms", args...)
	if err != nil {
		return nil, false, err
	}

	unreadable := func(reason string) ([]metricAlarm, bool, error) {
		return nil, false, xerrors.Wrap(replica.ErrResponse, "cloudwatch describe-alarms: "+reason)
	}

	var composite []json.RawMessage
	if raw, ok := body["CompositeAlarms"]; ok && (json.Unmarshal(raw, &composite) != nil || composite == nil) {
		return unreadable("CompositeAlarms が、null か、配列でない")
	}

	seen := map[string]bool{}
	alarms := make([]metricAlarm, 0, len(items))

	for _, it := range items {
		switch {
		case !slices.Contains(names, it.Name) || seen[it.Name]:
			return unreadable("AlarmName が、名指した名前でないか、重なっている")
		case it.Dimensions == nil || it.Enabled == nil || it.Alarm == nil || it.OK == nil || it.Insufficient == nil:
			return unreadable("Dimensions か ActionsEnabled か action の欄がありません")
		}

		seen[it.Name] = true

		a := metricAlarm{
			Name: it.Name, Namespace: it.Namespace, Metric: it.Metric, Dimensions: map[string]string{},
			Enabled: *it.Enabled, Actions: [3][]string{*it.Alarm, *it.OK, *it.Insufficient},
		}

		for _, d := range *it.Dimensions {
			if d.Name == nil || d.Value == nil {
				return unreadable("名前か値の欠けた次元が在る")
			}

			if _, dup := a.Dimensions[*d.Name]; dup {
				return unreadable("同じ名前の次元が2つ在る")
			}

			a.Dimensions[*d.Name] = *d.Value
		}

		alarms = append(alarms, a)
	}

	return alarms, len(composite) > 0, nil
}

// caller は、検証の role の partition とアカウント。
type caller struct {
	Partition, Account string
}

// readCaller は、sts get-caller-identity から partition とアカウントを読みます。JSON でないもの、同じ key の重なり、ARN の形で
// ない Arn、アカウントの ID の形でないか Arn のアカウントと違う Account は replica.ErrResponse にする。
func readCaller(aws replica.AWSFunc, region string) (caller, error) {
	raw, err := aws("sts", "get-caller-identity", "--region", region, "--output", "json")
	if err != nil {
		return caller{}, err
	}

	var body struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || replica.DuplicateKey(raw) {
		return caller{}, xerrors.Wrap(replica.ErrResponse, "sts get-caller-identity")
	}

	arn := strings.Split(body.Arn, ":")
	if len(arn) < 6 || arn[0] != "arn" || !partitionPattern.MatchString(arn[1]) || !replica.AccountPattern.MatchString(body.Account) || arn[4] != body.Account {
		return caller{}, xerrors.Wrap(replica.ErrResponse, "sts get-caller-identity")
	}

	return caller{Partition: arn[1], Account: body.Account}, nil
}

// selector は、VPC の中の資源を1つだけ選ぶ読み取り。kind は種類の公開の語、filter は、VPC の filter と併せて、その資源だけを
// 選ぶ filter。1つに決まらない応答は、readOne が拒む。
type selector struct {
	kind, op, list, id, filter string
}

// VPC が一緒に作る資源。
var (
	defaultGroup   = selector{"security-group", "describe-security-groups", "SecurityGroups", "GroupId", "Name=group-name,Values=default"}
	mainRouteTable = selector{"route-table", "describe-route-tables", "RouteTables", "RouteTableId", "Name=association.main,Values=true"}
)

// single は、selector で1つだけ選んだ資源のうち、段が読むもの。
type single struct {
	ID   string
	Tags map[string]string
	// Zone は subnet の AvailabilityZone。ほかの種類と、欄が無いときは空。
	Zone string
}

// readOne は、VPC vpc の中から sel が選ぶ資源を読みます。describe の退化に加えて、要素がちょうど1つでない応答、ID の欠けと
// 形の外、VpcId が vpc と違う要素、subnet の文字列でない AvailabilityZone、読めない Tags は replica.ErrResponse にする。
func readOne(aws replica.AWSFunc, region, vpc string, sel selector) (single, error) {
	items, _, err := describe[map[string]json.RawMessage](aws, sel.list, "ec2", sel.op, "--filters", "Name=vpc-id,Values="+vpc, sel.filter, "--region", region, "--output", "json")
	if err != nil {
		return single{}, err
	}

	unreadable := xerrors.Wrap(replica.ErrResponse, "ec2 "+sel.op)
	if len(items) != 1 {
		return single{}, unreadable
	}

	var (
		one   single
		owner string
		tags  []rawTag
	)

	if json.Unmarshal(items[0][sel.id], &one.ID) != nil || json.Unmarshal(items[0]["VpcId"], &owner) != nil || !idPattern(sel.kind).MatchString(one.ID) || owner != vpc {
		return single{}, unreadable
	}

	if raw, ok := items[0]["AvailabilityZone"]; ok && sel.kind == "subnet" && json.Unmarshal(raw, &one.Zone) != nil {
		return single{}, unreadable
	}

	if raw, ok := items[0]["Tags"]; ok && json.Unmarshal(raw, &tags) != nil {
		return single{}, unreadable
	}

	var ok bool
	if one.Tags, ok = tagMap(tags); !ok {
		return single{}, unreadable
	}

	return one, nil
}

// readImplicit は、VPC vpc が一緒に作った資源 im の ID と tag を読みます（readOne を見よ）。
func readImplicit(aws replica.AWSFunc, region, vpc string, im selector) (string, map[string]string, error) {
	one, err := readOne(aws, region, vpc, im)

	return one.ID, one.Tags, err
}

// readSpare は、VPC vpc の中の、ID が id の、fixture が usecase に渡さない予備の資源（kind は subnet か route-table）を読みます。
// readOne の退化に加えて、ID が id と違う要素と、subnet の AvailabilityZone の欠け（null と空文字を含む）は
// replica.ErrResponse にする。
func readSpare(aws replica.AWSFunc, region, vpc, kind, id string) (single, error) {
	sel := selector{"subnet", "describe-subnets", "Subnets", "SubnetId", "Name=subnet-id,Values=" + id}
	if kind == "route-table" {
		sel = selector{"route-table", "describe-route-tables", "RouteTables", "RouteTableId", "Name=route-table-id,Values=" + id}
	}

	one, err := readOne(aws, region, vpc, sel)
	if err != nil {
		return single{}, err
	}

	if one.ID != id || (kind == "subnet" && one.Zone == "") {
		return single{}, xerrors.Wrap(replica.ErrResponse, "ec2 "+sel.op)
	}

	return one, nil
}

// readServiceZones は、region の service の、interface 型の endpoint service が在る AZ の名前を読みます。describe の退化に
// 加えて、ServiceName が名指した service と違う要素、型を読めない要素（ServiceType の欠け・空・空文字の型・同じ型の重なり）、interface 型を
// 持つ要素がちょうど1つでない応答、その要素の AvailabilityZones の欠け（null を含む）と空文字の要素は replica.ErrResponse に
// する。空の配列は欠けでない。
func readServiceZones(aws replica.AWSFunc, region, service string) ([]string, error) {
	name := serviceName(region, service)

	items, _, err := describe[struct {
		Name  string `json:"ServiceName"`
		Types []struct {
			Type string `json:"ServiceType"`
		} `json:"ServiceType"`
		Zones *[]string `json:"AvailabilityZones"`
	}](aws, "ServiceDetails", "ec2", "describe-vpc-endpoint-services", "--service-names", name, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var (
		found   []*[]string
		unknown bool
	)

	for _, it := range items {
		types := make([]string, 0, len(it.Types))
		for _, typ := range it.Types {
			types = append(types, typ.Type)
		}

		unknown = unknown || it.Name != name || len(types) == 0 || slices.Contains(types, "") || len(slices.Compact(slices.Sorted(slices.Values(types)))) != len(types)

		if slices.Contains(types, typeInterface) {
			found = append(found, it.Zones)
		}
	}

	if unknown || len(found) != 1 || found[0] == nil || slices.Contains(*found[0], "") {
		return nil, xerrors.Wrap(replica.ErrResponse, "ec2 describe-vpc-endpoint-services: 名指した service でない要素か、型を読めない要素が在るか、interface 型の要素がちょうど1つでないか、AvailabilityZones を読めない")
	}

	return *found[0], nil
}
