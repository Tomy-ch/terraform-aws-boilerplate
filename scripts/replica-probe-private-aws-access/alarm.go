package main

import (
	"maps"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// alarmKind は、alarm の種類の公開の語。記録は、この種類に alarm の名前を持つ（宣言の names_output の output は、記録の
// Outputs に入らない）。
const alarmKind = "metric-alarm"

// declaredAlarm は、interface 型の endpoint ep の alarm の、宣言どおりの形を返します。次元は endpoint 自身の ID と service を
// 指し、action は有効で、3つの状態の action は通知先の Topic だけ。
func declaredAlarm(name string, ep endpoint, vpc, topicARN string) metricAlarm {
	return metricAlarm{
		Name: name, Namespace: "AWS/PrivateLinkEndpoints", Metric: "PacketsDropped", Enabled: true,
		Dimensions: map[string]string{"Endpoint Type": typeInterface, "Service Name": ep.Service, "VPC Endpoint Id": ep.ID, "VPC Id": vpc},
		Actions:    [3][]string{{topicARN}, {topicARN}, {topicARN}},
	}
}

// alarmFaults は、alarm got が want と違う点を、固定の文で返します。合えば空。
func alarmFaults(got, want metricAlarm) []string {
	var faults []string

	if got.Namespace != want.Namespace || got.Metric != want.Metric {
		faults = append(faults, "metric が AWS/PrivateLinkEndpoints の PacketsDropped でない")
	}

	if !sameSet(slices.Collect(maps.Keys(got.Dimensions)), slices.Collect(maps.Keys(want.Dimensions))) {
		faults = append(faults, "次元の名前の集合が違う")
	}

	for _, name := range slices.Sorted(maps.Keys(want.Dimensions)) {
		if v, ok := got.Dimensions[name]; ok && v != want.Dimensions[name] {
			faults = append(faults, "次元 "+name+" が、その service の endpoint を指さない")
		}
	}

	if got.Enabled != want.Enabled {
		faults = append(faults, "action が有効（ActionsEnabled）でない")
	}

	for i, state := range []string{"ALARM", "OK", "INSUFFICIENT_DATA"} {
		if !sameSet(got.Actions[i], want.Actions[i]) {
			faults = append(faults, state+" の action が、通知先の Topic だけでない")
		}
	}

	return faults
}

// alarm は、interface 型の endpoint ごとの alarm が4つ在り、どれも、その service の endpoint 自身の ID を次元に持つ
// PacketsDropped の alarm で、action が有効で、3つの状態の action が通知先の Topic だけであることを確かめます。
func alarm(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	names := make([]string, 0, len(interfaceServices()))
	for _, svc := range interfaceServices() {
		names = append(names, alarmName(s.Args.Run, svc.Name))
	}

	if !sameSet(names, rec.Resources[alarmKind]) {
		return xerrors.Wrap(replica.ErrPrecondition, "記録の alarm の名前が、interface 型の service の alarm の名前と違う")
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

	alarms, composite, err := readAlarms(s.Env.AWS, s.Args.Region, names)
	if err != nil {
		return err
	}

	if len(alarms) != len(names) || composite {
		s.Report.Fail("alarm が、interface 型の endpoint ごとの metric の alarm ちょうど4つでない")

		return nil
	}

	topicARN := strings.Join([]string{"arn", who.Partition, "sns", s.Args.Region, who.Account, rec.Outputs[outTopicName]}, ":")
	pointed := make([]string, 0, len(alarms))

	for _, svc := range interfaceServices() {
		name := alarmName(s.Args.Run, svc.Name)
		got := alarms[slices.IndexFunc(alarms, func(a metricAlarm) bool { return a.Name == name })]
		pointed = append(pointed, got.Dimensions["VPC Endpoint Id"])

		if faults := alarmFaults(got, declaredAlarm(name, by[svc.Name], rec.Outputs[outVPC], topicARN)); len(faults) > 0 {
			s.Report.Fail(svc.Name + " の endpoint の alarm が、宣言と違う: " + strings.Join(faults, "、"))
		} else {
			s.Report.OK(svc.Name + " の endpoint の alarm は、その endpoint 自身を次元に持ち、action は有効で、通知先の Topic だけ")
		}
	}

	if sameSet(pointed, pointed) {
		s.Report.OK("4つの alarm は、互いに違う endpoint を指す")
	} else {
		s.Report.Fail("2つ以上の alarm が、同じ endpoint を指す")
	}

	return nil
}
