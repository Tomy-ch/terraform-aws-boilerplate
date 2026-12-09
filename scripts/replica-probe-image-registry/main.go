// Package main は、image-registry の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った複製に
// 対して、image-registry に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は make が持つ。
//
//	replica-probe-image-registry grants -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-image-registry settings -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-image-registry policy-deny -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-image-registry deny -decl <宣言> -run <複製の project> -work <作業> -region <region> -resident <常駐の project>
//	replica-probe-image-registry grants-retired -decl <宣言> -run <複製の project> -work <作業> -region <region>
//
// grants-retired は、最後の destroy の後に走る段（宣言の post_probes）。ほかは destroy の前。
//
// aws の書き込みは、policy-deny の2つの要求に限る（ADR-0702 決定26・27）。対象は、記録に在るこの run の repository だけで、
// どちらも拒まれなくても何も変えない: repository は push を受けておらず空で、壊れた manifest は受理されず、存在しない
// digest の削除は何も消さない。資源を作る操作と消す操作は持たない。
package main

import (
	"os"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const tool = "replica-probe-image-registry"

// clock は、段が待つ口。
type clock struct {
	sleep func(time.Duration)
}

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/image-registry.json）の probes と post_probes の和と
// 同じ集合にする（違えば、どの段の起動も 2 で終える）。
func steps(c clock) map[string]replica.Step {
	return map[string]replica.Step{
		"grants":         {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: grants},
		"settings":       {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: settings},
		"policy-deny":    {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: policyDeny},
		"deny":           {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: deny},
		"grants-retired": {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: grantsRetired(c)},
	}
}

// replicaSet は、記録から読んだ、この run の複製の識別子。
type replicaSet struct {
	partition, account, region string
	keyARN, keyID              string
	// repositories は、論理名の順（api、worker）の repository の名前と、その push の role の名前。
	repositories []repository
}

type repository struct {
	name, publisher string
}

// logicalNames は、fixture が作る repository の論理名。記録の output の名前の頭になる。
var logicalNames = []string{"api", "worker"}

// readReplica は、記録 rec から、この run の複製の識別子を読みます。鍵の ARN の形が違うか、名前の output が欠ければ
// ErrRecord にする。
func readReplica(rec replica.Record) (replicaSet, error) {
	a := strings.Split(rec.Outputs["kms_key_arn"], ":")
	if len(a) != 6 || a[0] != "arn" || a[1] == "" || a[2] != "kms" || a[3] != rec.Region || !replica.AccountPattern.MatchString(a[4]) ||
		a[5] != "key/"+rec.Outputs["kms_key_id"] || !replica.KeyIDPattern.MatchString(rec.Outputs["kms_key_id"]) {
		return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "鍵の ARN と ID")
	}

	r := replicaSet{partition: a[1], account: a[4], region: rec.Region, keyARN: rec.Outputs["kms_key_arn"], keyID: rec.Outputs["kms_key_id"]}

	for _, n := range logicalNames {
		repo, role := rec.Outputs[n+"_repository_name"], rec.Outputs[n+"_publisher_role_name"]
		if repo == "" || role == "" {
			return replicaSet{}, xerrors.Wrap(replica.ErrRecord, "repository と push の role の名前")
		}

		r.repositories = append(r.repositories, repository{name: repo, publisher: role})
	}

	return r, nil
}

// repositoryARN は、この run の repository name の ARN を返します。
func (r replicaSet) repositoryARN(name string) string {
	return "arn:" + r.partition + ":ecr:" + r.region + ":" + r.account + ":repository/" + name
}

// roleARN は、この run のアカウントの role name の ARN を返します。
func (r replicaSet) roleARN(name string) string {
	return "arn:" + r.partition + ":iam::" + r.account + ":role/" + name
}

// replicaOf は、段の記録を読み、この run の複製の識別子を返します。
func replicaOf(s *replica.Stage) (replicaSet, error) {
	rec, err := s.Record()
	if err != nil {
		return replicaSet{}, err
	}

	return readReplica(rec)
}

func main() {
	os.Exit(replica.Main(tool, steps(clock{sleep: time.Sleep}), os.Args[1:], replica.HostEnv()))
}
