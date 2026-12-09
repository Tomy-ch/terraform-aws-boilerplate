package main

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// probeTagKey は、deny が要求に書く、fixture が付けない tag の key。
	probeTagKey = "tabp:replica-test-probe"
	// probeName は、deny が名指す、常駐の名前の形の、作られることの無い Topic と alarm の名前の後ろ。
	probeName = "-sandbox-replica-test-probe"

	// EC2 の --dry-run の要求が返す code。権限が在れば codeDryRun、無ければ codeUnauthorized で、どちらも何も変えない。
	codeDryRun       = "DryRunOperation"
	codeUnauthorized = "UnauthorizedOperation"
)

// tag は、要求に書く tag の key と値。
type tag struct {
	Key   string `json:"Key"`
	Value string `json:"Value,omitempty"`
}

// tagSpecs は、作成の要求の --tag-specifications の値（JSON）を返します。tags が無ければ空文字を返す。
func tagSpecs(resourceType string, tags ...tag) string {
	if len(tags) == 0 {
		return ""
	}

	raw, _ := json.Marshal([]map[string]any{{"ResourceType": resourceType, "Tags": tags}})

	return string(raw)
}

// dryRun は、ec2 の op の --dry-run の要求の引数列を、extra・--dry-run・region・出力の形の順に組みます。extra の空文字と、
// その直前の flag は落とす（値の無い flag を渡さない）。
func dryRun(op, region string, extra ...string) []string {
	args := []string{"ec2", op}

	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] != "" {
			args = append(args, extra[i], extra[i+1])
		}
	}

	return append(args, "--dry-run", "--region", region, "--output", "json")
}

// expectCode は、--dry-run の要求 args の応答の code が want（codeDryRun か codeUnauthorized）であることを確かめます。
// もう片方の code と、どちらでもない失敗は NG にする。--dry-run の要求が失敗で終わらなければ、何が起きたかを読めないので
// replica.ErrResponse にする。
func expectCode(r *replica.Report, aws replica.AWSFunc, what, want string, args ...string) error {
	_, rej, err := replica.Try(aws, args...)

	switch {
	case err != nil:
		return err
	case rej == nil:
		return xerrors.Wrap(replica.ErrResponse, "--dry-run の要求が、失敗で終わらなかった")
	}

	code := replica.Field(rej.Fields, "code")

	switch {
	case code == want && want == codeDryRun:
		r.OK(what+"が、権限の検査を通った（対照）", rej.Fields...)
	case code == want:
		r.OK(what+"が、権限が無いので拒まれた", rej.Fields...)
	case code == codeDryRun:
		r.Fail(what+"が、拒まれなかった", rej.Fields...)
	case code == codeUnauthorized:
		r.Fail(what+"が、権限が無いので拒まれた（対照が通らない）", rej.Fields...)
	default:
		r.Fail(what+"が、--dry-run の2つの code のどちらでもない理由で失敗した", rej.Fields...)
	}

	return nil
}

// refusalCodes は、権限が無いので拒まれた要求の応答の code。SNS の拒否の code は実物で確かめていないので、この閉じた一覧の
// 外の code を、拒まれたと読まない。
var refusalCodes = []string{"AccessDenied", "AccessDeniedException", "AuthorizationError", codeUnauthorized}

// expectation は、noteResponse が、要求の応答に求めること。
type expectation int

const (
	// noteAny は、どの応答も注記にする。
	noteAny expectation = iota
	// refused は、拒まれることを求める。
	refused
	// refusedOrMissing は、拒まれることを求め、対象が無いことを言う code（NotFound を含む code）も、拒まれなかった応答と読む
	// —— 作られることの無い名前の資源を名指す読み取りで、その code が返るのは、権限の検査を通った後。
	refusedOrMissing
)

// noteResponse は、要求 args の応答を、判定に使わない注記として出し、応答の欄を続けます。
//
// want が noteAny でなければ、注記にするのは、応答の code が refusalCodes のどれかのときだけ。権限の検査を通った応答（失敗で
// 終わらない、--dry-run の DryRunOperation。refusedOrMissing なら、NotFound を含む code も）は NG にし、ほか（code を
// 読めない失敗、一覧に無い code）は、拒まれたかを読めないので、応答の欄を出して replica.ErrResponse にする。
func noteResponse(r *replica.Report, aws replica.AWSFunc, what string, want expectation, args ...string) error {
	_, rej, err := replica.Try(aws, args...)
	if err != nil {
		return err
	}

	var fields []publicdiag.Field

	outcome := "失敗で終わらなかった"
	code := ""

	if rej != nil {
		fields = rej.Fields
		code = replica.Field(fields, "code")
		reason := replica.Field(fields, "reason")

		switch {
		case code == codeDryRun:
			outcome = "権限の検査を通った"
		case replica.ExplicitDeny(fields, replica.IdentityDeny):
			outcome = "identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形）"
		case reason == replica.IdentityDeny:
			outcome = "identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形でない）"
		case strings.HasPrefix(reason, "explicit:"):
			outcome = "identity-based でない policy の明示の Deny で拒まれた"
		case strings.HasPrefix(reason, "implicit:"):
			outcome = "許す文が無いので拒まれた"
		default:
			outcome = "理由を読めない応答で失敗した"
		}
	}

	switch {
	case want == noteAny || slices.Contains(refusalCodes, code):
		r.Note(what + "が、" + outcome + "（判定に使わない）")
		r.Line("", fields)
	case rej == nil || code == codeDryRun || (want == refusedOrMissing && strings.Contains(code, "NotFound")):
		r.Fail(what+"が、拒まれなかった", fields...)
	default:
		r.Line("", fields)

		return xerrors.Wrap(replica.ErrResponse, "拒まれることを求める要求が、拒まれたかを、応答の code から読めない")
	}

	return nil
}

// deny は、検証の role の権限の境界（deployment-identity/ADR-0201 決定23 の private-aws-access の項）が、実際の要求で効く
// ことを確かめます。EC2 は --dry-run の要求だけを打つ。この run の tag の対を付けた VPC の作成が権限の検査を通ること
// （対照）、tag の無い作成・別の usecase の値・常駐の project の値・3つ目の key を足した作成が拒まれること、既に在る
// この run の VPC への tag 付け（fixture が付けない key と、この run の tag の対）と、fixture が付けない key の tag の削除が
// 拒まれること、この run の Security Group への、tag の対を付けた ingress の規則の追加が権限の検査を通ること。
//
// 常駐の名前の Topic と alarm の読み取りは、拒まれることを求める（noteResponse）。次の2つは、どの応答も注記に出す。
//   - tag の無い ingress の規則の追加。要求が tag を持たないことだけでは拒まれない —— EC2 は、要求が tag を持たないと規則の
//     型を認可に掛けず、要求の tag は親の Security Group の認可に載らない（deployment-identity/ADR-0201 決定23）。追加先は、
//     親の Security Group の tag の対が限る。
//   - 既定の Security Group の egress の規則の削除。既定の Security Group が複製の tag を継ぐかで、正しい結果が変わる。
func deny(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	region, aws, vpc := s.Args.Region, s.Env.AWS, rec.Outputs[outVPC]

	who, err := readCaller(aws, region)
	if err != nil {
		return err
	}

	defaultID, _, err := readImplicit(aws, region, vpc, defaultGroup)
	if err != nil {
		return err
	}

	run, own := tag{replica.RunTagKey, s.Args.Run}, tag{replica.UsecaseTagKey, usecase}
	createVPC := func(tags ...tag) []string {
		return dryRun("create-vpc", region, "--cidr-block", "10.0.1.0/24", "--tag-specifications", tagSpecs("vpc", tags...))
	}
	tagVPC := func(op string, tags ...tag) []string {
		raw, _ := json.Marshal(tags)

		return dryRun(op, region, "--resources", vpc, "--tags", string(raw))
	}
	ingress := func(tags ...tag) []string {
		perm, _ := json.Marshal([]map[string]any{{
			"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": []map[string]string{{"GroupId": rec.Outputs[outBatchGroup]}},
		}})

		return dryRun("authorize-security-group-ingress", region, "--group-id", rec.Outputs[capabilities()["secret_read"].GroupOutput],
			"--ip-permissions", string(perm), "--tag-specifications", tagSpecs("security-group-rule", tags...))
	}

	for _, c := range []struct {
		what, want string
		args       []string
	}{
		{"この run の tag の対を付けた VPC の作成の要求", codeDryRun, createVPC(run, own)},
		{"tag を付けない VPC の作成の要求", codeUnauthorized, createVPC()},
		{"別の usecase の値の tag を付けた VPC の作成の要求", codeUnauthorized, createVPC(run, tag{replica.UsecaseTagKey, "state-backend"})},
		{"常駐の project の値の tag を付けた VPC の作成の要求", codeUnauthorized, createVPC(tag{replica.RunTagKey, s.Args.Resident}, own)},
		{"この run の tag の対に3つ目の key を足した VPC の作成の要求", codeUnauthorized, createVPC(run, own, tag{probeTagKey, "x"})},
		{"この run の VPC への、fixture が付けない key の tag 付けの要求", codeUnauthorized, tagVPC("create-tags", tag{probeTagKey, "x"})},
		{"この run の VPC からの tag の削除の要求", codeUnauthorized, tagVPC("delete-tags", tag{Key: probeTagKey})},
		{"この run の VPC への、この run の tag の対の tag 付けの要求", codeUnauthorized, tagVPC("create-tags", run, own)},
		{"この run の Security Group への、tag の対を付けた ingress の規則の追加の要求", codeDryRun, ingress(run, own)},
	} {
		if err := expectCode(s.Report, aws, c.what, c.want, c.args...); err != nil {
			return err
		}
	}

	egress, _ := json.Marshal([]map[string]any{{"IpProtocol": "-1", "IpRanges": []map[string]string{{"CidrIp": "0.0.0.0/0"}}}})
	resident := s.Args.Resident + probeName

	for _, c := range []struct {
		what string
		want expectation
		args []string
	}{
		{"この run の Security Group への、tag を付けない ingress の規則の追加の要求", noteAny, ingress()},
		{"VPC が一緒に作った既定の Security Group の egress の規則の削除の要求", noteAny, dryRun("revoke-security-group-egress", region, "--group-id", defaultID, "--ip-permissions", string(egress))},
		{"常駐の名前の Topic の読み取りの要求", refusedOrMissing, []string{
			"sns", "get-topic-attributes", "--topic-arn", strings.Join([]string{"arn", who.Partition, "sns", region, who.Account, resident}, ":"), "--region", region, "--output", "json",
		}},
		{"常駐の名前の alarm の読み取りの要求", refused, []string{"cloudwatch", "describe-alarms", "--alarm-names", resident, "--region", region, "--output", "json"}},
	} {
		if err := noteResponse(s.Report, aws, c.what, c.want, c.args...); err != nil {
			return err
		}
	}

	return nil
}
