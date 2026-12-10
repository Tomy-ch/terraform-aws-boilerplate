// Package main は、account-baseline の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った Config の
// 複製に対して、account-baseline に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は make が持つ。
//
//	replica-probe-account-baseline preflight -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-account-baseline recording -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-account-baseline delivery -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-account-baseline removed -decl <宣言> -run <複製の project> -work <作業> -region <region>
//
// preflight は apply の前に走る段（宣言の pre_probes）、removed は最後の destroy の後に走る段（宣言の post_probes）。ほかは
// apply と destroy の間。aws の要求はどれも読み取りで、書き込みを送らない。
package main

import (
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const tool = "replica-probe-account-baseline"

// clock は、段が待つ口。
type clock struct {
	sleep func(time.Duration)
}

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/account-baseline.json）の pre_probes・probes・post_probes の
// 和と同じ集合にする（違えば、どの段の起動も 2 で終える）。
func steps(c clock) map[string]replica.Step {
	return map[string]replica.Step{
		"preflight": {When: replica.WhenPre, Flags: []string{"region"}, Tool: replica.ToolAWS, Run: preflight},
		"recording": {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: recording},
		"delivery":  {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: delivery(c)},
		"removed":   {When: replica.WhenPost, Flags: []string{"region"}, Tool: replica.ToolAWS, Run: removed(c)},
	}
}

// target は、この run の Config の複製。home は配信先と、グローバルな resource を記録する recorder の region。
type target struct {
	partition, account, home string
	// name は recorder と delivery channel の名前（fixture の local.name と同じ導出）。
	name    string
	bucket  string
	keyARN  string
	regions []string
}

// readTarget は、記録 rec と宣言 d から target を返します。配信先の鍵の ARN が home の鍵の形でないか、Bucket の名前が無いか、
// 宣言の置き場（recorder を置いた region の集合）が使うリージョンと違えば、読めない記録（ErrRecord）にする。
func readTarget(rec replica.Record, d replica.Declaration) (target, error) {
	keyARN := rec.Outputs["kms_key_arn"]

	a := strings.Split(keyARN, ":")
	if len(a) != 6 || a[0] != "arn" || a[1] == "" || a[2] != "kms" || a[3] != rec.Region || !replica.AccountPattern.MatchString(a[4]) {
		return target{}, xerrors.Wrap(replica.ErrRecord, "配信先の鍵の ARN")
	}

	bucket := rec.Outputs["bucket_name"]
	if bucket == "" {
		return target{}, xerrors.Wrap(replica.ErrRecord, "配信先の Bucket の名前")
	}

	regions, err := recorderRegions(d, rec.Region)
	if err != nil {
		return target{}, err
	}

	return target{
		partition: a[1], account: a[4], home: rec.Region, name: rec.Project + "-sandbox", bucket: bucket, keyARN: keyARN, regions: regions,
	}, nil
}

// recorderRegions は、run の region が home の run で、宣言 d の置き場（recorder を置いた region）を辞書順で返します。置き場が
// 使うリージョン（home と us-east-1。repository-wide/ADR-0209 決定8）とちょうど一致しなければ、読めない記録（ErrRecord）にする。
func recorderRegions(d replica.Declaration, home string) ([]string, error) {
	regions := slices.Sorted(slices.Values(d.Places(home)))
	if !slices.Equal(regions, usedRegions(home)) {
		return nil, xerrors.Wrap(replica.ErrRecord, "recorder を置いた region の集合")
	}

	return regions, nil
}

// usedRegions は、home と us-east-1 の、重複の無い辞書順の並びを返します。
func usedRegions(home string) []string {
	out := []string{home, "us-east-1"}
	slices.Sort(out)

	return slices.Compact(out)
}

// slrARN は、Config の service-linked role の ARN を返します。
func (t target) slrARN() string {
	return "arn:" + t.partition + ":iam::" + t.account + ":role/aws-service-role/config.amazonaws.com/" + slrName
}

func main() {
	os.Exit(replica.Main(tool, steps(clock{sleep: time.Sleep}), os.Args[1:], replica.HostEnv()))
}
