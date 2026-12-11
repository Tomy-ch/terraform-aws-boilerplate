package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const defaultBus = "default"

// rulesQuery と targetsQuery は、欄の無い応答（0件）でも、aws CLI に空の配列と null の NextToken を出させる。空の stdout は、
// 該当が無いとは読まない。
const (
	rulesQuery   = "{Rules: Rules || `[]`, NextToken: NextToken}"
	targetsQuery = "{Targets: Targets || `[]`, NextToken: NextToken}"
)

var (
	eventsNamePattern = regexp.MustCompile(`^[._A-Za-z0-9-]{1,64}$`)
	arnServicePattern = regexp.MustCompile(`^[a-z0-9-]+$`)
	arnRegionPattern  = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[0-9]$`)
)

// eventsPage は、rulesQuery・targetsQuery を通した events の一覧の応答を読みます。JSON でないか、どの object でも同じ key の
// 重なりが在るか、NextToken がちょうど null でないか、ほかの続きの頁の欄を持てば replica.ErrResponse。
func eventsPage(raw []byte, call string) (map[string]json.RawMessage, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call)
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
	}

	token, ok := body["NextToken"]
	delete(body, "NextToken")

	if !ok || string(token) != "null" || truncated(body, true) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在るか、頁の欄を読めない")
	}

	return body, nil
}

// listRules は、既定の event bus の、prefix で始まる名前の rule を返します。応答は、すべての要素が prefix で始まり、この
// region の1つの partition とアカウントの rule でなければならず、外れた要素は replica.ErrResponse に、aws の失敗はそのまま返す。
func listRules(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	const call = "events list-rules"

	raw, err := aws("events", "list-rules", "--event-bus-name", defaultBus, "--name-prefix", prefix, "--query", rulesQuery, "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	body, err := eventsPage(raw, call)
	if err != nil {
		return nil, err
	}

	var rules []struct {
		Name         *string `json:"Name"`
		ARN          *string `json:"Arn"`
		EventBusName *string `json:"EventBusName"`
	}
	if err := json.Unmarshal(body["Rules"], &rules); err != nil || rules == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": Rules がありません")
	}

	var (
		names []string
		owner string
	)

	for _, r := range rules {
		if r.Name == nil || !eventsNamePattern.MatchString(*r.Name) {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Name が rule の名前の形でない")
		}

		var (
			partition, account string
			ok                 bool
		)
		if r.ARN != nil {
			partition, account, ok = ruleARN(*r.ARN, *r.Name, region)
		}

		switch {
		case !ok:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Arn が、この region の既定の event bus の、その名前の rule の ARN でない")
		case owner != "" && partition+":"+account != owner:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": rule の partition かアカウントが揃っていない")
		case r.EventBusName != nil && *r.EventBusName != defaultBus:
			return nil, xerrors.Wrap(replica.ErrResponse, call+": EventBusName が既定の event bus でない")
		case !strings.HasPrefix(*r.Name, prefix):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 要求した接頭辞の外の rule が在る")
		case slices.Contains(names, *r.Name):
			return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Name が重なっている")
		}

		owner = partition + ":" + account
		names = append(names, *r.Name)
	}

	return names, nil
}

// ruleARN は、arn が `arn:<partition>:events:<region>:<アカウントの ID>:rule/<name>` なら、その partition とアカウントを返します。
func ruleARN(arn, name, region string) (string, string, bool) {
	a := strings.Split(arn, ":")
	if len(a) != 6 || a[0] != "arn" || !slices.Contains(topicPartitions, a[1]) || a[2] != "events" || a[3] != region ||
		!replica.AccountPattern.MatchString(a[4]) || a[5] != "rule/"+name {
		return "", "", false
	}

	return a[1], a[4], true
}

// targetARN は、arn が `arn:<partition>:<service>:<region>:<アカウントの ID>:<resource>` の形（region とアカウントは空でもよい）
// かを返します。宛先の service とアカウントは問わない。
func targetARN(arn string) bool {
	a := strings.SplitN(arn, ":", 6)

	return len(a) == 6 && a[0] == "arn" && slices.Contains(topicPartitions, a[1]) && arnServicePattern.MatchString(a[2]) &&
		(a[3] == "" || arnRegionPattern.MatchString(a[3])) && (a[4] == "" || replica.AccountPattern.MatchString(a[4])) && a[5] != ""
}

// listTargets は、既定の event bus で、rules の1つずつの target を列挙し、target 1件ごとに親の rule の名前と target の Id を
// 返します。どれか1つの rule を読めなければ、部分の結果を返さない。
func listTargets(aws replica.AWSFunc, rules []string, region string) ([]child, error) {
	const call = "events list-targets-by-rule"

	var out []child

	for _, rule := range rules {
		// rule の名前は `-` で始められるので、flag と1つの引数にして渡す。
		raw, err := aws("events", "list-targets-by-rule", "--rule="+rule, "--event-bus-name", defaultBus, "--query", targetsQuery,
			"--region", region, "--output", "json")
		if err != nil {
			return nil, err
		}

		body, err := eventsPage(raw, call)
		if err != nil {
			return nil, err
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
			case t.ID == nil || !eventsNamePattern.MatchString(*t.ID) || t.ARN == nil || !targetARN(*t.ARN):
				return nil, xerrors.Wrap(replica.ErrResponse, call+": Id か Arn が target の形でない")
			case slices.Contains(ids, *t.ID):
				return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ Id が重なっている")
			}

			ids = append(ids, *t.ID)
			out = append(out, child{parent: rule, id: *t.ID})
		}
	}

	return out, nil
}
