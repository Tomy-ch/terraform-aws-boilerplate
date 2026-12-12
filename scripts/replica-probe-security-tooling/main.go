// Package main は、security-tooling の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った
// GuardDuty の finding の通知の経路の複製に対して、配線の確かめを実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。
//
//	replica-probe-security-tooling wiring -decl <宣言> -run <複製の project> -work <作業> -region <region>
//
// aws の要求はどれも読み取りで、GuardDuty を呼ばず、message を送りも受けもしない（security-tooling/ADR-0103 の検証方法）。
package main

import (
	"os"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const tool = "replica-probe-security-tooling"

// alarmKind は、alarm の種類の公開の語。記録は、この種類に alarm の名前を持つ（宣言の names_output の output は、記録の
// Outputs に入らない）。
const alarmKind = "metric-alarm"

// alarmCount は、通知の経路の alarm の数（security-tooling/ADR-0103 決定5）。
const alarmCount = 4

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/security-tooling.json）の probes と同じ集合にする。
func steps() map[string]replica.Step {
	return map[string]replica.Step{
		"wiring": {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: wiring},
	}
}

// replicaSet は、この run の複製の識別子。partition とアカウントは Topic の鍵の ARN から取る。
type replicaSet struct {
	partition, account, region string
	rule, queue, topic         string
	topicKeyARN, dlqKeyID      string
	dlqAlias                   string
	// alarms は、宣言の names の順の alarm の名前。
	alarms []string
}

// readReplica は、記録 rec から、この run の複製の識別子を読みます。2つの鍵の ARN が rec の region の同じ partition と
// アカウントの、記録の ID の鍵でないか、名前の output が欠けるか、alarm が alarmCount 個でなければ ErrRecord にする。
func readReplica(rec replica.Record) (replicaSet, error) {
	keys := make([][]string, 0, 2)

	for _, k := range []string{"topic", "dlq"} {
		a := strings.Split(rec.Outputs[k+"_kms_key_arn"], ":")
		if len(a) != 6 || a[0] != "arn" || a[1] == "" || a[2] != "kms" || a[3] != rec.Region || !replica.AccountPattern.MatchString(a[4]) ||
			a[5] != "key/"+rec.Outputs[k+"_kms_key_id"] || !replica.KeyIDPattern.MatchString(rec.Outputs[k+"_kms_key_id"]) {
			return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "鍵の ARN と ID")
		}

		keys = append(keys, a)
	}

	if keys[0][1] != keys[1][1] || keys[0][4] != keys[1][4] {
		return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "2つの鍵の partition とアカウント")
	}

	r := replicaSet{
		partition: keys[0][1], account: keys[0][4], region: rec.Region,
		rule: rec.Outputs["rule_name"], queue: rec.Outputs["queue_name"], topic: rec.Outputs["topic_name"],
		topicKeyARN: rec.Outputs["topic_kms_key_arn"], dlqKeyID: rec.Outputs["dlq_kms_key_id"], dlqAlias: rec.Outputs["dlq_kms_alias_name"],
		alarms: rec.Resources[alarmKind],
	}

	if r.rule == "" || r.queue == "" || r.topic == "" || r.dlqAlias == "" {
		return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "rule・queue・Topic・alias の名前")
	}

	if len(r.alarms) != alarmCount {
		return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "alarm の名前")
	}

	return r, nil
}

// arn は、この run の partition・region・アカウントの、service の resource の ARN を返します。
func (r replicaSet) arn(service, resource string) string {
	return strings.Join([]string{"arn", r.partition, service, r.region, r.account, resource}, ":")
}

func main() {
	os.Exit(replica.Main(tool, steps(), os.Args[1:], replica.HostEnv()))
}
