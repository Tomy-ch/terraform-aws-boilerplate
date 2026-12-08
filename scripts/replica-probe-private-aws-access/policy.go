package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// statementKeys は、endpoint policy の文が持ってよい key。ほかの key（NotAction・NotResource・NotPrincipal など）は、
// 許す範囲を別の形で広げうるので、在れば宣言と違うと数える。
var statementKeys = []string{"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}

// statement は、endpoint policy の1つの文を、比べる形に正規化したもの。Actions と Resources は並べた集合、Condition は
// 演算子 → key → 値の並べた集合。
type statement struct {
	Effect string
	// AnyPrincipal は、Principal が文字列の "*" か。
	AnyPrincipal bool
	Actions      []string
	Resources    []string
	Condition    map[string]map[string][]string
	// Unknown は、statementKeys の外の key。
	Unknown []string
}

// stringSet は、文字列か文字列の配列の JSON を、並べた集合にします。どちらでもなければ false を返す。
func stringSet(raw json.RawMessage) ([]string, bool) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return nil, false
	}

	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}

	var many []string
	if json.Unmarshal(raw, &many) != nil || many == nil {
		return nil, false
	}

	slices.Sort(many)

	return slices.Compact(many), true
}

// parsePolicy は、endpoint の PolicyDocument（JSON の文字列）の文を、正規化して返します。空の文字列、JSON でないもの、
// 同じ key の重なり、Statement が無いか空のもの、文字列でも配列でもない Action・Resource、null か読めない Condition は
// replica.ErrResponse にする。Statement は、1つの object と配列の両方を受ける。
func parsePolicy(doc string) ([]statement, error) {
	unreadable := func(reason string) ([]statement, error) {
		return nil, xerrors.Wrap(replica.ErrResponse, "PolicyDocument: "+reason)
	}

	var body struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if doc == "" || json.Unmarshal([]byte(doc), &body) != nil || replica.DuplicateKey([]byte(doc)) {
		return unreadable("空か、JSON でないか、同じ key が2回在る")
	}

	var raws []map[string]json.RawMessage
	if json.Unmarshal(body.Statement, &raws) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(body.Statement, &one) != nil {
			return unreadable("Statement がありません")
		}

		raws = []map[string]json.RawMessage{one}
	}

	if len(raws) == 0 || slices.ContainsFunc(raws, func(m map[string]json.RawMessage) bool { return m == nil }) {
		return unreadable("Statement が空")
	}

	out := make([]statement, 0, len(raws))

	for _, raw := range raws {
		st := statement{AnyPrincipal: string(bytes.TrimSpace(raw["Principal"])) == `"*"`}

		for _, key := range slices.Sorted(maps.Keys(raw)) {
			if !slices.Contains(statementKeys, key) {
				st.Unknown = append(st.Unknown, key)
			}
		}

		if e, ok := raw["Effect"]; ok && json.Unmarshal(e, &st.Effect) != nil {
			return unreadable("Effect が文字列でない")
		}

		for key, dst := range map[string]*[]string{"Action": &st.Actions, "Resource": &st.Resources} {
			if v, ok := raw[key]; ok {
				if *dst, ok = stringSet(v); !ok {
					return unreadable(key + " が、文字列でも文字列の配列でもない")
				}
			}
		}

		if c, ok := raw["Condition"]; ok {
			var ops map[string]map[string]json.RawMessage
			if json.Unmarshal(c, &ops) != nil || ops == nil {
				return unreadable("Condition が、null か、読めない")
			}

			st.Condition = map[string]map[string][]string{}

			for op, keys := range ops {
				st.Condition[op] = map[string][]string{}

				for k, v := range keys {
					if st.Condition[op][k], ok = stringSet(v); !ok {
						return unreadable("Condition の値が、文字列でも文字列の配列でもない")
					}
				}
			}
		}

		out = append(out, st)
	}

	return out, nil
}

// statementFaults は、文 got が want と違う点を、固定の文で返します。合えば空。
func statementFaults(got, want statement) []string {
	var faults []string

	if got.Effect != want.Effect {
		faults = append(faults, "Effect が Allow でない")
	}

	if !got.AnyPrincipal {
		faults = append(faults, `Principal が "*" でない`)
	}

	if !slices.Equal(got.Actions, want.Actions) {
		faults = append(faults, "Action の集合が違う")
	}

	if !slices.Equal(got.Resources, want.Resources) {
		faults = append(faults, "Resource の集合が違う")
	}

	if !maps.EqualFunc(got.Condition, want.Condition, func(a, b map[string][]string) bool { return maps.EqualFunc(a, b, slices.Equal[[]string]) }) {
		faults = append(faults, "Condition が違う")
	}

	if len(got.Unknown) > 0 {
		faults = append(faults, "Sid・Effect・Principal・Action・Resource・Condition のほかの key を持つ")
	}

	return faults
}

// declaredStatement は、宣言の service の endpoint policy の、ただ1つの文を返します。interface 型は、その service の
// Action を、主体と資源の両方がこのアカウントのときだけ許す。gateway 型は、ECR の layer の Bucket の object の取得だけを
// 許し、条件を持たない。
func declaredStatement(service string, who caller, region string) statement {
	if service == gatewayService {
		return statement{Effect: "Allow", AnyPrincipal: true, Actions: []string{"s3:GetObject"}, Resources: []string{layerObjectsARN(who.Partition, region)}}
	}

	st := statement{
		Effect: "Allow", AnyPrincipal: true, Resources: []string{"*"},
		Condition: map[string]map[string][]string{"StringEquals": {"aws:PrincipalAccount": {who.Account}, "aws:ResourceAccount": {who.Account}}},
	}

	for _, svc := range interfaceServices() {
		if svc.Name == service {
			st.Actions = slices.Sorted(slices.Values(svc.Actions))
		}
	}

	return st
}

// policy は、5つの endpoint の endpoint policy が、宣言の文ちょうど1つであることを確かめます。
func policy(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	who, err := readCaller(s.Env.AWS, s.Args.Region)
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

	for _, name := range services() {
		sts, err := parsePolicy(by[name].Policy)
		if err != nil {
			return err
		}

		faults := []string{"文がちょうど1つでない"}
		if len(sts) == 1 {
			faults = statementFaults(sts[0], declaredStatement(name, who, s.Args.Region))
		}

		if len(faults) > 0 {
			s.Report.Fail(name + " の endpoint policy が、宣言と違う: " + strings.Join(faults, "、"))
		} else {
			s.Report.OK(name + " の endpoint policy は、宣言の文ちょうど1つ")
		}
	}

	return nil
}
