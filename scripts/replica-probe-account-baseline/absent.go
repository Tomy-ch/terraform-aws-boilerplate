package main

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// absence は、region の1つの一覧が、数える要素を1つも持たないことの確かめ。
type absence struct {
	// call は、aws の引数の頭（`--region` と `--output` の前まで）。
	call []string
	// list は、応答の一覧の欄の名前。
	list string
	// counted は、要素を数えるか。nil なら全部を数える。要素を読めなければ error。
	counted func(item json.RawMessage) (bool, error)
	ok, ng  string
}

// 作る前の段（preflight）と destroy の後の段（removed）が見る一覧。
var (
	// サービスが作る recorder（servicePrincipal を持つ）は、利用者の recorder と別に在りうるので数えない。
	recordersBefore = absence{
		call: []string{"configservice", "list-configuration-recorders"}, list: "ConfigurationRecorderSummaries", counted: customerRecorder,
		ok: "region に利用者の recorder が無い", ng: "region に利用者の recorder が在る（前の run の残りか、持ち主の決まらない recorder）",
	}
	channelsBefore = absence{
		call: []string{"configservice", "describe-delivery-channels"}, list: "DeliveryChannels",
		ok: "region に delivery channel が無い", ng: "region に delivery channel が在る（前の run の残りか、持ち主の決まらない channel）",
	}
	retentionBefore = absence{
		call: []string{"configservice", "describe-retention-configurations"}, list: "RetentionConfigurations",
		ok: "region に retention configuration が無い", ng: "region に retention configuration が在る（前の run の残りか、持ち主の決まらない設定）",
	}
	retentionAfter = absence{
		call: retentionBefore.call, list: retentionBefore.list,
		ok: "region に retention configuration が残っていない", ng: "region に retention configuration が destroy の後に残っている",
	}
)

// checkAbsent は、region の一覧 a が数える要素を1つも持たなければ OK、持てば数を添えて NG にします。応答を読めなければ
// ErrResponse を返す。
func checkAbsent(s *replica.Stage, region string, a absence) error {
	raw, err := s.Env.AWS(append(append([]string{}, a.call...), "--region", region, "--output", "json")...)
	if err != nil {
		return err
	}

	what := a.call[0] + " " + a.call[1]

	items, err := readList(raw, what, a.list)
	if err != nil {
		return err
	}

	n := 0

	for _, item := range items {
		count := true
		if a.counted != nil {
			if count, err = a.counted(item); err != nil {
				return xerrors.Wrap(replica.ErrResponse, what)
			}
		}

		if count {
			n++
		}
	}

	if n == 0 {
		s.Report.OK(a.ok)
	} else {
		s.Report.Fail(a.ng, publicdiag.Field{Name: "count", Value: strconv.Itoa(n)})
	}

	return nil
}

// readList は、応答 raw の一覧の欄 list の要素を返します。「無い」と読む応答なので、同じ key の重なり、一覧の欄の欠けと null、
// 続きの頁（空でない NextToken）と、在って null か文字列でない頁の欄を、読めない応答（ErrResponse）にする。
func readList(raw []byte, what, list string) ([]json.RawMessage, error) {
	var body map[string]json.RawMessage

	var items []json.RawMessage

	switch {
	case replica.DuplicateKeyExact(raw) || json.Unmarshal(raw, &body) != nil:
		return nil, xerrors.Wrap(replica.ErrResponse, what)
	case json.Unmarshal(body[list], &items) != nil || items == nil:
		return nil, xerrors.Wrap(replica.ErrResponse, what+": "+list+" がありません")
	}

	if token, ok := body["NextToken"]; ok {
		var next *string
		if json.Unmarshal(token, &next) != nil || next == nil || *next != "" {
			return nil, xerrors.Wrap(replica.ErrResponse, what+": 続きの頁が在るか、頁の欄を読めない")
		}
	}

	return items, nil
}

// customerRecorder は、recorder の一覧の要素が、利用者の recorder（servicePrincipal が無いか空）かを返します。要素が object で
// ないか、servicePrincipal が文字列でないか、大文字小文字だけが違う servicePrincipal の欄を持てば error（構造体への読み取りは
// それらを1つの欄に畳み、どちらを採ったかで判定が変わる）。
func customerRecorder(item json.RawMessage) (bool, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(item, &fields); err != nil || fields == nil {
		return false, xerrors.Wrap(replica.ErrResponse, "recorder の要素")
	}

	for k := range fields {
		if k != "servicePrincipal" && strings.EqualFold(k, "servicePrincipal") {
			return false, xerrors.Wrap(replica.ErrResponse, "recorder の servicePrincipal")
		}
	}

	raw, ok := fields["servicePrincipal"]
	if !ok {
		return true, nil
	}

	var principal *string
	if err := json.Unmarshal(raw, &principal); err != nil {
		return false, xerrors.Wrap(replica.ErrResponse, "recorder の servicePrincipal")
	}

	return principal == nil || *principal == "", nil
}

// slrAbsent は、Config の service-linked role の get-role が NoSuchEntity で拒まれれば true、読めれば false を返します。ほかの
// 理由で拒まれれば、判定できないとして ErrResponse を返す。
func slrAbsent(s *replica.Stage) (bool, error) {
	_, ae, err := replica.Try(s.Env.AWS, "iam", "get-role", "--role-name", slrName, "--output", "json")

	switch {
	case err != nil:
		return false, err
	case ae == nil:
		return false, nil
	case replica.Field(ae.Fields, "code") == "NoSuchEntity":
		return true, nil
	}

	s.Report.Line("Config の service-linked role を読めない", ae.Fields)

	return false, xerrors.Wrap(replica.ErrResponse, "iam get-role")
}
