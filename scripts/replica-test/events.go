package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// defaultBus は、複製の rule を置く event bus。
const defaultBus = "default"

// eventsNamePattern は、rule の名前と target の Id の文法（`.`・`-`・`_`・英数字の 1 から 64 文字）。
var eventsNamePattern = regexp.MustCompile(`^[._A-Za-z0-9-]{1,64}$`)

// listRules は、region の既定の event bus の rule の名前のうち、prefix で始まるものを返します。どの object でも同じ key の
// 重なり、Rules の欄が無いか null、続きの頁の欄（在って null のものも）、Name が文法の外の要素、Arn が
// `arn:<partition>:events:<region>:<アカウントの ID>:rule/<Name>` でない要素、EventBusName が既定でない要素、同じ Name の重なりは
// （prefix で絞る前に見る）replica.ErrResponse に、aws の失敗はそのまま返す。
func listRules(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	const call = "events list-rules"

	raw, err := aws("events", "list-rules", "--event-bus-name", defaultBus, "--name-prefix", prefix, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call)
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
	}

	if truncated(body, true) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在るか、頁の欄を読めない")
	}

	var rules []struct {
		Name         *string `json:"Name"`
		ARN          *string `json:"Arn"`
		EventBusName *string `json:"EventBusName"`
	}
	if err := json.Unmarshal(body["Rules"], &rules); err != nil || rules == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": Rules がありません")
	}

	var names []string

	for _, r := range rules {
		switch {
		case r.Name == nil || !eventsNamePattern.MatchString(*r.Name):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Name が rule の名前の形でない")
		case r.ARN == nil || !ruleARN(*r.ARN, *r.Name, region):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Arn が、この region の既定の event bus の、その名前の rule の ARN でない")
		case r.EventBusName != nil && *r.EventBusName != defaultBus:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": EventBusName が既定の event bus でない")
		case slices.Contains(names, *r.Name):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Name が重なっている")
		}

		names = append(names, *r.Name)
	}

	return slices.DeleteFunc(names, func(n string) bool { return !strings.HasPrefix(n, prefix) }), nil
}

// ruleARN は、arn が、region の既定の event bus の、名前が name の rule の ARN（`arn:<partition>:events:<region>:<アカウントの
// ID>:rule/<name>`）かを返します。
func ruleARN(arn, name, region string) bool {
	a := strings.Split(arn, ":")

	return len(a) == 6 && a[0] == "arn" && slices.Contains(topicPartitions, a[1]) && a[2] == "events" && a[3] == region &&
		replica.AccountPattern.MatchString(a[4]) && a[5] == "rule/"+name
}

// listTargets は、region の既定の event bus の rules の1つずつの target を読み、1件ごとの rule の名前を返します。どの object
// でも同じ key の重なり、Targets の欄が無いか null、続きの頁の欄（在って null のものも）、Id が文法の外か Arn が無いか空の
// 要素、同じ rule の中の同じ Id の重なりは replica.ErrResponse に、aws の失敗はそのまま返す。1つの rule でも読めなければ、
// それまでに読んだ数を返さない。
func listTargets(aws replica.AWSFunc, rules []string, region string) ([]string, error) {
	const call = "events list-targets-by-rule"

	var parents []string

	for _, rule := range rules {
		// rule の名前は `-` で始められるので、flag と1つの引数にして渡す。
		raw, err := aws("events", "list-targets-by-rule", "--rule="+rule, "--event-bus-name", defaultBus, "--region", region, "--output", "json")
		if err != nil {
			return nil, err
		}

		var body map[string]json.RawMessage
		if err := json.Unmarshal(raw, &body); err != nil {
			return nil, xerrors.Wrap(replica.ErrResponse, call)
		}

		if replica.DuplicateKey(raw) {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
		}

		if truncated(body, true) {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在るか、頁の欄を読めない")
		}

		var targets []struct {
			ID  *string `json:"Id"`
			ARN *string `json:"Arn"`
		}
		if err := json.Unmarshal(body["Targets"], &targets); err != nil || targets == nil {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Targets がありません")
		}

		var ids []string

		for _, t := range targets {
			switch {
			case t.ID == nil || !eventsNamePattern.MatchString(*t.ID) || t.ARN == nil || !strings.HasPrefix(*t.ARN, "arn:"):
				return nil, xerrors.Wrap(replica.ErrResponse, call+": Id か Arn が target の形でない")
			case slices.Contains(ids, *t.ID):
				return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Id が重なっている")
			}

			ids = append(ids, *t.ID)
			parents = append(parents, rule)
		}
	}

	return parents, nil
}
