package main

import (
	"maps"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// endpoints は、複製の VPC の endpoint が、宣言の5つの service（interface 型4つと S3 の gateway 型）とちょうど同じ集合で、
// どれも available で、関連付け（subnet・Security Group・Route Table）が宣言とちょうど同じ集合であること（既定の
// Security Group が付いていないことを含む）と、機能の Security Group の規則が、その機能を使う消費者からの tcp 443 だけで
// あることを確かめます。VPC が一緒に作った既定の Security Group と main の Route Table が複製の tag を持つかは、判定に
// 使わない注記として出す。
func endpoints(s *replica.Stage) error {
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

	caps := capabilities()

	for _, name := range slices.Sorted(maps.Keys(caps)) {
		rules, err := readRules(s.Env.AWS, s.Args.Region, rec.Outputs[caps[name].GroupOutput])
		if err != nil {
			return err
		}

		sources := make([]string, 0, len(caps[name].Consumers))
		for _, c := range caps[name].Consumers {
			sources = append(sources, rec.Outputs[c])
		}

		if faults := ruleFaults(rules, sources); len(faults) > 0 {
			s.Report.Fail(name + " の endpoint の Security Group の規則が、宣言と違う: " + strings.Join(faults, "、"))
		} else {
			s.Report.OK(name + " の endpoint の Security Group の規則は、その機能を使う消費者からの tcp 443 だけ")
		}
	}

	return implicitNotes(s, rec.Outputs[outVPC])
}

// sameSet は、a と b が、重なりの無い同じ集合かを返します。
func sameSet(a, b []string) bool {
	x, y := slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))

	return slices.Equal(x, y) && len(slices.Compact(x)) == len(a)
}

// services は、宣言の service を、interface 型、gateway 型の順で返します。
func services() []string {
	names := make([]string, 0, 5)
	for _, svc := range interfaceServices() {
		names = append(names, svc.Name)
	}

	return append(names, gatewayService)
}

// byService は、eps を宣言の service の名前（ecr.api など）で引ける map にします。集合が宣言とちょうど同じ（interface 型
// 4つと gateway 型1つ。余りも、欠けも、同じ service の重なりも、型の違いも無い）でなければ、2つ目の値で理由を返す。
func byService(eps []endpoint, region string) (map[string]endpoint, string) {
	want := services()
	by := map[string]endpoint{}

	for _, ep := range eps {
		name := strings.TrimPrefix(ep.Service, serviceName(region, ""))

		wantType := typeInterface
		if name == gatewayService {
			wantType = typeGateway
		}

		_, dup := by[name]

		switch {
		case !slices.Contains(want, name) || name == ep.Service:
			return nil, "宣言に無い service の endpoint が在る"
		case dup:
			return nil, "同じ service の endpoint が2つ在る"
		case ep.Type != wantType:
			return nil, "endpoint の型が宣言と違う"
		}

		by[name] = ep
	}

	if len(by) != len(want) {
		return nil, "宣言の service の endpoint が欠ける"
	}

	return by, ""
}

// association は、endpoint の関連付け。
type association struct {
	Subnets, Groups, Routes []string
}

// declared は、宣言の service の endpoint の、宣言どおりの関連付けを、記録の ID で返します。interface 型は2つの subnet と
// 機能の Security Group、gateway 型は Route Table だけ。
func declared(rec replica.Record, service string) association {
	if service == gatewayService {
		return association{Subnets: []string{}, Groups: []string{}, Routes: []string{rec.Outputs[outRouteTable]}}
	}

	a := association{Subnets: []string{rec.Outputs[outSubnetA], rec.Outputs[outSubnetC]}, Routes: []string{}}

	for _, svc := range interfaceServices() {
		if svc.Name == service {
			a.Groups = []string{rec.Outputs[capabilities()[svc.Capability].GroupOutput]}
		}
	}

	return a
}

// associationFaults は、ep が available でないこと、interface 型の private DNS が有効でないこと、関連付けが want と
// ちょうど同じ集合でないことを、固定の文で返します。合えば空。
func associationFaults(ep endpoint, want association) []string {
	var faults []string

	if ep.State != "available" {
		faults = append(faults, "State が available でない")
	}

	if ep.Type == typeInterface && !ep.PrivateDNS {
		faults = append(faults, "private DNS が有効でない")
	}

	if !sameSet(ep.Subnets, want.Subnets) {
		faults = append(faults, "subnet の集合が違う")
	}

	if !sameSet(ep.Groups, want.Groups) {
		faults = append(faults, "Security Group の集合が違う")
	}

	if !sameSet(ep.Routes, want.Routes) {
		faults = append(faults, "Route Table の集合が違う")
	}

	return faults
}

// checkAssociations は、宣言の service ごとに、endpoint の関連付けが宣言どおりかの確かめを1つずつ出します。
func checkAssociations(r *replica.Report, by map[string]endpoint, rec replica.Record) {
	for _, name := range services() {
		if faults := associationFaults(by[name], declared(rec, name)); len(faults) > 0 {
			r.Fail(name + " の endpoint が、宣言と違う: " + strings.Join(faults, "、"))
		} else {
			r.OK(name + " の endpoint は available で、関連付けは宣言とちょうど同じ")
		}
	}
}

// ruleFaults は、機能の Security Group の規則が、sources の Security Group の1つずつからの tcp 443 の ingress だけで、
// egress を持たないことから外れる点を、固定の文で返します。合えば空。
func ruleFaults(rules []rule, sources []string) []string {
	var (
		faults []string
		from   []string
		shape  bool
		egress bool
	)

	for _, r := range rules {
		if r.Egress {
			egress = true

			continue
		}

		from = append(from, r.Source)
		shape = shape || r.Protocol != "tcp" || r.From != 443 || r.To != 443 || r.Open || r.Source == ""
	}

	if egress {
		faults = append(faults, "egress の規則を持つ")
	}

	if shape {
		faults = append(faults, "Security Group の参照の tcp 443 でない ingress が在る")
	}

	if !sameSet(from, sources) {
		faults = append(faults, "ingress の参照先が、その機能を使う消費者の集合と違う")
	}

	return faults
}

// implicitNotes は、VPC が一緒に作った既定の Security Group と main の Route Table が、複製の2つの tag を持つかを、判定に
// 使わない注記として出します。読み取りの失敗と読めない応答は、error で返す。
func implicitNotes(s *replica.Stage, vpc string) error {
	for _, c := range []struct {
		what string
		im   implicit
	}{{"VPC の既定の Security Group", defaultGroup}, {"VPC の main の Route Table", mainRouteTable}} {
		_, tags, err := readImplicit(s.Env.AWS, s.Args.Region, vpc, c.im)
		if err != nil {
			return err
		}

		for _, key := range []string{replica.RunTagKey, replica.UsecaseTagKey} {
			verb := "持たない"
			if _, ok := tags[key]; ok {
				verb = "持つ"
			}

			s.Report.Note(c.what + " は、tag " + key + " を" + verb + "（判定に使わない）")
		}
	}

	return nil
}
