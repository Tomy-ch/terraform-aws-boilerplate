package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// errUnproven は、残存を、同じ run の正の対照で裏づけられない種類が在ることを表します（空の一覧を受ける種類の列挙が空で
// 正の対照が通っていないか、正の対照が見た ID の一覧が無く、ID を名指して読めていない）。
var errUnproven = xerrors.New("❌ 正の対照の裏づけが無い種類が在るので、残存を判定できません")

// inventory は、宣言の接頭辞と tag で見つけた資源。宣言に無い種類は列挙せず、その欄は nil のままになる。
type inventory struct {
	buckets []string
	aliases []string
	targets map[string]string // aliases の名前ごとの参照先の鍵の ID（aliases と同じ応答から読む）
	roles   []string
	keys    []replicaKey

	logGroups            []string
	deliverySources      []string
	deliveryDestinations []string
	alarms               []string
	trails               []string
	topics               []string
	policies             []string
	scheduleGroups       []string
	schedules            []string
	chatConfigurations   []string
	repositories         []string
	recorders            []string
	deliveryChannels     []string
	rules                []string
	queues               []string

	// children は、親の名前で見分ける種類ごとの、宣言の接頭辞で始まる名前の親に属する資源。
	children map[string][]child

	// tagged と members は、ID で見分ける種類ごとの、tag の列挙（usecase の tag。run を問わない）と、所属の列挙（VPC が一緒に
	// 作るものを除く前）。
	tagged  map[string][]ec2Item
	members map[string][]ec2Item
}

// child は、親の名前で見分ける種類の1件。id は、親の中での識別子（購読は持たず空）。
type child struct {
	parent string
	id     string
}

// held は、消さない余剰の報告の識別子（親の名前。id を持てば `<親の名前>/<id>`）を返します。
func (c child) held() string {
	if c.id == "" {
		return c.parent
	}

	return c.parent + "/" + c.id
}

// named は、名前で見分ける種類 kind の、宣言の接頭辞で始まる名前の欄を返します。名前で見分ける種類でなければ nil。
func (inv *inventory) named(kind string) *[]string {
	switch kind {
	case "s3-bucket":
		return &inv.buckets
	case "kms-alias":
		return &inv.aliases
	case "iam-role":
		return &inv.roles
	case "log-group":
		return &inv.logGroups
	case "log-delivery-source":
		return &inv.deliverySources
	case "log-delivery-destination":
		return &inv.deliveryDestinations
	case "metric-alarm":
		return &inv.alarms
	case "cloudtrail-trail":
		return &inv.trails
	case topicKind:
		return &inv.topics
	case "iam-policy":
		return &inv.policies
	case "scheduler-schedule-group":
		return &inv.scheduleGroups
	case "scheduler-schedule":
		return &inv.schedules
	case "chatbot-slack-channel":
		return &inv.chatConfigurations
	case "ecr-repository":
		return &inv.repositories
	case "config-recorder":
		return &inv.recorders
	case "config-delivery-channel":
		return &inv.deliveryChannels
	case ruleKind:
		return &inv.rules
	case "sqs-queue":
		return &inv.queues
	}

	return nil
}

// listed は、名前か親の名前で見分ける種類 kind の、宣言の接頭辞で見つけた資源の数を返します。
func (inv inventory) listed(kind string) int {
	if k, _ := replica.LookupKind(kind); k.Identity == replica.ByParent {
		return len(inv.children[kind])
	}

	return len(inv.names(kind))
}

const (
	subscriptionKind = "sns-subscription"
	topicKind        = "sns-topic"
	ruleKind         = "events-rule"
	targetKind       = "events-target"
)

// listedKinds は、宣言した種類のうち、名前か親の名前で見分けるものを、種類の表の順で返します。
func listedKinds(d declaration) []replica.Kind {
	var out []replica.Kind

	for _, k := range replica.Kinds() {
		if _, ok := d.Kinds[k.Name]; ok && (k.Identity == replica.ByName || k.Identity == replica.ByParent) {
			out = append(out, k)
		}
	}

	return out
}

// names は、名前で見分ける種類 kind の、宣言の接頭辞で始まる名前を返します。
func (inv inventory) names(kind string) []string {
	if p := inv.named(kind); p != nil {
		return *p
	}

	return nil
}

type replicaKey struct {
	id       string
	run      string
	state    string
	multi    bool
	deletion time.Time
}

// enumerate は、宣言した種類について、宣言の接頭辞で始まる名前（名前で見分ける種類）と、readKeys が選ぶ鍵を列挙します。aws の失敗と
// 読めない応答は error で返し、0件と読まない。Bucket・alias・role・鍵の絞る前の一覧は空にならない —— Bucket と role は sandbox の
// 常駐のものが在り、alias は KMS が region ごとに用意する alias/aws/ の alias を鍵が無くても返し、鍵は residue の時点でもこの run の
// 鍵が削除待ちで残る。そのため空なら列挙が壊れているとして replica.ErrResponse にする（「残っていない」を空の列挙で通さない）。
// replica.Kind.EmptyOK の種類は、空の一覧を受ける。ID で見分ける種類は、tag の列挙と、vpcs が tag の列挙の VPC から選んだ VPC の
// 所属の列挙を読む。vpcs が nil か、選んだ VPC が無ければ、所属の列挙を起動しない。
func enumerate(aws replica.AWSFunc, d declaration, region string, vpcs func(tagged []ec2Item) []string) (inventory, error) {
	var inv inventory

	for _, k := range namedKinds(d) {
		names, err := listers[k.Name](aws, d, k, region, &inv)
		if err != nil {
			return inventory{}, err
		}

		*inv.named(k.Name) = names
	}

	for _, k := range listedKinds(d) {
		if k.Identity != replica.ByParent {
			continue
		}

		found, err := childListers[k.Name](aws, d, k, region, inv)
		if err != nil {
			return inventory{}, err
		}

		if inv.children == nil {
			inv.children = map[string][]child{}
		}

		inv.children[k.Name] = found
	}

	if _, ok := d.Kinds[keyKind]; ok {
		var err error
		if inv.keys, err = readKeys(aws, d, region); err != nil {
			return inventory{}, err
		}
	}

	ids := idKinds(d)
	if len(ids) == 0 {
		return inv, nil
	}

	inv.tagged, inv.members = map[string][]ec2Item{}, map[string][]ec2Item{}

	var parents []string

	for _, k := range ids {
		tagged, err := listTagged(aws, k, d.Usecase, region)
		if err != nil {
			return inventory{}, err
		}

		inv.tagged[k.Name] = tagged

		if k.Name == vpcKind && vpcs != nil {
			parents = vpcs(tagged)
		}

		if !k.Member {
			continue
		}

		if inv.members[k.Name], err = listMembers(aws, k, parents, region); err != nil {
			return inventory{}, err
		}
	}

	return inv, nil
}

// found は、ID で見分ける種類 kind の、tag の列挙と所属の列挙のどちらかに出た資源を、同じ ID を1回だけにして返します。
func (inv inventory) found(kind string) []ec2Item {
	return distinct(inv.tagged[kind], inv.members[kind])
}

var listers = map[string]func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, inv *inventory) ([]string, error){
	"s3-bucket": func(aws replica.AWSFunc, d declaration, k replica.Kind, _ string, _ *inventory) ([]string, error) {
		return listNames(aws, "Buckets", "Name", k.Lead(d.NamePrefix), false, "s3api", "list-buckets", "--output", "json")
	},
	"kms-alias": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, inv *inventory) ([]string, error) {
		names, targets, err := listAliases(aws, k.Lead(d.NamePrefix), region)
		inv.targets = targets

		return names, err
	},
	"iam-role": func(aws replica.AWSFunc, d declaration, k replica.Kind, _ string, _ *inventory) ([]string, error) {
		return listNames(aws, "Roles", "RoleName", k.Lead(d.NamePrefix), false, "iam", "list-roles", "--output", "json")
	},
	"log-group": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "logGroups", "logGroupName", k.Lead(d.NamePrefix), true,
			"logs", "describe-log-groups", "--log-group-name-prefix", k.Lead(d.NamePrefix), "--region", region, "--output", "json")
	},
	"log-delivery-source": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "deliverySources", "name", k.Lead(d.NamePrefix), true, "logs", "describe-delivery-sources", "--region", region, "--output", "json")
	},
	"log-delivery-destination": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "deliveryDestinations", "name", k.Lead(d.NamePrefix), true, "logs", "describe-delivery-destinations", "--region", region, "--output", "json")
	},
	"metric-alarm": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "MetricAlarms", "AlarmName", k.Lead(d.NamePrefix), true,
			"cloudwatch", "describe-alarms", "--alarm-types", "MetricAlarm", "--alarm-name-prefix", k.Lead(d.NamePrefix), "--region", region, "--output", "json")
	},
	"cloudtrail-trail": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "trailList", "Name", k.Lead(d.NamePrefix), true, "cloudtrail", "describe-trails", "--no-include-shadow-trails", "--region", region, "--output", "json")
	},
	topicKind: func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listTopics(aws, k.Lead(d.NamePrefix), region)
	},
	"ecr-repository": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "repositories", "repositoryName", k.Lead(d.NamePrefix), true, "ecr", "describe-repositories", "--region", region, "--output", "json")
	},
	// 一覧は、サービスが作る recorder（servicePrincipal を持つ）も返す。名前の接頭辞で絞る。
	"config-recorder": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "ConfigurationRecorderSummaries", "name", k.Lead(d.NamePrefix), true,
			"configservice", "list-configuration-recorders", "--region", region, "--output", "json")
	},
	"config-delivery-channel": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "DeliveryChannels", "name", k.Lead(d.NamePrefix), true, "configservice", "describe-delivery-channels", "--region", region, "--output", "json")
	},
	"iam-policy": func(aws replica.AWSFunc, d declaration, k replica.Kind, _ string, _ *inventory) ([]string, error) {
		return listNames(aws, "Policies", "PolicyName", k.Lead(d.NamePrefix), true, "iam", "list-policies", "--scope", "Local", "--output", "json")
	},
	"scheduler-schedule-group": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listScheduleGroups(aws, k.Lead(d.NamePrefix), region)
	},
	// schedule は group の中に在る。group を省いた列挙に頼らず、region の全部の group（名前で絞らない。複製の名前の schedule は、
	// どの group にも置ける）を1つずつ読む。複製の接頭辞で始まらない group の中に在ったものは、`<group>/<名前>` で返す —— 残りには
	// 数えるが、この run の名前とは読まない（別の group の同じ名前の schedule で、正の対照を通さない）。group の名前は `-` で
	// 始められるので、flag と1つの引数にして渡す。
	"scheduler-schedule": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		groups, err := listScheduleGroups(aws, "", region)
		if err != nil {
			return nil, err
		}

		var names []string

		for _, group := range groups {
			in, err := listNames(aws, "Schedules", "Name", k.Lead(d.NamePrefix), true,
				"scheduler", "list-schedules", "--group-name="+group, "--region", region, "--output", "json")
			if err != nil {
				return nil, err
			}

			for _, name := range in {
				if !strings.HasPrefix(group, k.Lead(d.NamePrefix)) {
					name = group + "/" + name
				}

				names = append(names, name)
			}
		}

		return names, nil
	},
	// 置き場は種類が決める（replica.Kind.Place）。region には、その置き場が渡る。
	"chatbot-slack-channel": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "SlackChannelConfigurations", "ConfigurationName", k.Lead(d.NamePrefix), true,
			"chatbot", "describe-slack-channel-configurations", "--region", region, "--output", "json")
	},
	ruleKind: func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listRules(aws, k.Lead(d.NamePrefix), region)
	},
	"sqs-queue": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listQueues(aws, k.Lead(d.NamePrefix), region)
	},
}

// childListers は、親の名前で見分ける種類ごとの列挙。inv は、名前で見分ける親を列挙した後のもの。
var childListers = map[string]func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, inv inventory) ([]child, error){
	subscriptionKind: func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ inventory) ([]child, error) {
		topic, _ := replica.LookupKind(k.Parent)

		topics, err := listSubscriptions(aws, topic.Lead(d.NamePrefix), region)
		if err != nil {
			return nil, err
		}

		out := make([]child, 0, len(topics))
		for _, name := range topics {
			out = append(out, child{parent: name})
		}

		return out, nil
	},
	targetKind: func(aws replica.AWSFunc, _ declaration, _ replica.Kind, region string, inv inventory) ([]child, error) {
		return listTargets(aws, inv.names(ruleKind), region)
	},
}

// listScheduleGroups は、region の schedule group の名前のうち、prefix で始まるものを返します（prefix が空なら全部）。
func listScheduleGroups(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	return listNames(aws, "ScheduleGroups", "Name", prefix, true, "scheduler", "list-schedule-groups", "--region", region, "--output", "json")
}

// topicPartitions は、TopicArn の partition の欄に受ける値。
var topicPartitions = []string{"aws", "aws-cn", "aws-us-gov"}

// topicNamePattern は、topic の名前の文法（英数字・`-`・`_` の 1 から 256 文字。FIFO の topic は末尾が `.fifo` で、それを含めて
// 256 文字まで）。
var topicNamePattern = regexp.MustCompile(`^(?:[A-Za-z0-9_-]{1,256}|[A-Za-z0-9_-]{1,251}\.fifo)$`)

// listTopics は、region の topic の名前（TopicArn の最後の `:` の後ろ）のうち、prefix で始まるものを返します。どの object でも
// 同じ key の重なり（replica.DuplicateKey）、Topics の欄が無いか null、続きの頁の欄（在って null のものも）、TopicArn が `arn:<partition>:sns:<region>:<アカウントの ID>:<名前>` の6欄で
// ない要素、partition が topicPartitions に無いか名前が topicNamePattern に当たらない要素（prefix で絞る前に見る）、同じ
// TopicArn の重なりは replica.ErrResponse に、aws の失敗はそのまま返す。
func listTopics(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	raw, err := aws("sns", "list-topics", "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics")
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: 同じ object に、同じ key が2回在る")
	}

	if truncated(body, true) {
		return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: 続きの頁が在るか、頁の欄を読めない")
	}

	var topics []struct {
		TopicARN *string `json:"TopicArn"`
	}
	if err := json.Unmarshal(body["Topics"], &topics); err != nil || topics == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: Topics がありません")
	}

	var names []string

	seen := map[string]bool{}

	for _, t := range topics {
		if t.TopicARN == nil {
			return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: TopicArn がありません")
		}

		name, ok := topicName(*t.TopicARN, region)
		if !ok {
			return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: TopicArn が、この region の topic の ARN の形でない")
		}

		if seen[*t.TopicARN] {
			return nil, xerrors.Wrap(replica.ErrResponse, "sns list-topics: 同じ TopicArn が重なっている")
		}

		seen[*t.TopicARN] = true

		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}

	return names, nil
}

// topicName は、arn が `arn:<partition>:sns:<region>:<アカウントの ID>:<名前>` の6欄で、partition が topicPartitions に在り、
// 名前が topicNamePattern に当たるときに、その名前を返します。
func topicName(arn, region string) (string, bool) {
	a := strings.Split(arn, ":")
	if len(a) != 6 || a[0] != "arn" || !slices.Contains(topicPartitions, a[1]) || a[2] != "sns" || a[3] != region ||
		!replica.AccountPattern.MatchString(a[4]) || !topicNamePattern.MatchString(a[5]) {
		return "", false
	}

	return a[5], true
}

// listSubscriptions は、region の購読のうち、topic の名前が prefix で始まるものの、1件ごとの topic の名前を返します。購読は
// state にも tag にも乗らないので、API の一覧から、topic の名前の形で見分ける（ADR-0401 決定16）。topic が消えた後に残った購読も、
// TopicArn を持つので数に入る。どの object でも同じ key の重なり、Subscriptions の欄が無いか null、続きの頁の欄（在って null の
// ものも）、SubscriptionArn の欠け、TopicArn がこの region の topic の ARN の形でない要素（prefix で絞る前に見る）は
// replica.ErrResponse に、aws の失敗はそのまま返す。
func listSubscriptions(aws replica.AWSFunc, prefix, region string) ([]string, error) {
	const call = "sns list-subscriptions"

	raw, err := aws("sns", "list-subscriptions", "--region", region, "--output", "json")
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

	var subscriptions []struct {
		SubscriptionARN *string `json:"SubscriptionArn"`
		TopicARN        *string `json:"TopicArn"`
	}
	if err := json.Unmarshal(body["Subscriptions"], &subscriptions); err != nil || subscriptions == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": Subscriptions がありません")
	}

	var topics []string

	seen := map[string]bool{}

	for _, sub := range subscriptions {
		if sub.SubscriptionARN == nil || *sub.SubscriptionARN == "" || sub.TopicARN == nil {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": SubscriptionArn か TopicArn がありません")
		}

		// 確認待ちの購読は、ARN でなく固定の語を持つので、重なってよい。
		if strings.HasPrefix(*sub.SubscriptionARN, "arn:") {
			if seen[*sub.SubscriptionARN] {
				return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ SubscriptionArn が重なっている")
			}

			seen[*sub.SubscriptionARN] = true
		}

		name, ok := topicName(*sub.TopicARN, region)
		if !ok {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": TopicArn が、この region の topic の ARN の形でない")
		}

		if strings.HasPrefix(name, prefix) {
			topics = append(topics, name)
		}
	}

	return topics, nil
}

// listNames は、aws の応答の list の欄の各要素から name の欄を取り、prefix で始まるものだけを返します。list の欄が
// 無い応答と、name の欄が文字列でないか空の要素と、続きの頁が在る応答（truncated）は replica.ErrResponse にする。list の欄が
// 空の応答は、emptyOK でなければ replica.ErrResponse にする。
func listNames(aws replica.AWSFunc, list, name, prefix string, emptyOK bool, args ...string) ([]string, error) {
	raw, err := aws(args...)
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1])
	}

	// 要素は map へ読むので、key は字面のまま比べる（tag の map は、大文字小文字だけが違う key を持てる）。
	if replica.DuplicateKeyExact(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": 同じ object に、同じ key が2回在る")
	}

	if truncated(body, emptyOK) {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": 続きの頁が在るか、頁の欄を読めない")
	}

	var items []map[string]any
	if err := json.Unmarshal(body[list], &items); err != nil || items == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+list+" がありません")
	}

	if len(items) == 0 && !emptyOK {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+list+" が1件も無い")
	}

	var names []string

	for _, item := range items {
		n, ok := item[name].(string)
		if !ok || strings.TrimSpace(n) == "" {
			return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+name+" がありません")
		}

		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}

	return names, nil
}

// truncated は、aws の一覧の応答が続きの頁を示すか（IsTruncated・Truncated が true か、Marker・NextMarker・
// ContinuationToken・NextToken・nextToken が空でないか、型が違う）を返します。strict なら、欄が在って null のものも、読めない応答として true にする（空の一覧を受ける種類の列挙。空の一覧を、頁の欄を読めないまま「残っていない」へ進めない）。aws CLI v2 は既定で頁を繋ぐので、続きが残る応答は想定の外であり、
// 残りの頁の資源を見ないまま照合を通さない。
func truncated(body map[string]json.RawMessage, strict bool) bool {
	for _, k := range []string{"IsTruncated", "Truncated"} {
		var b *bool
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &b) != nil || (b == nil && strict) || (b != nil && *b)) {
			return true
		}
	}

	for _, k := range []string{"Marker", "NextMarker", "ContinuationToken", "NextToken", "nextToken"} {
		var s *string
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &s) != nil || (s == nil && strict) || (s != nil && *s != "")) {
			return true
		}
	}

	return false
}

// responseQuery は、aws CLI に、応答を Response の欄に包んで出させる。一覧の欄の無い応答（0件）も `{"Response":{}}` になり、
// 空の stdout は、該当が無いとは読まない。
const responseQuery = "{Response: @}"

// wrappedList は、responseQuery を通した aws の応答から、list の欄の配列を返します。Response の中が持てる欄は list と
// NextToken だけで、list の欄が無ければ空の配列。JSON でないか、Response だけを持つ object でないか、どの object でも同じ key の
// 重なりが在るか、NextToken が在って null でないか、ほかの続きの頁の欄（truncated）か、ほかの欄を持つか、list の欄が配列で
// ない（null も）なら replica.ErrResponse。
func wrappedList(raw []byte, call, list string) (json.RawMessage, error) {
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(raw, &outer); err != nil || len(outer) != 1 {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 応答を Response に包んだ object でない")
	}

	if replica.DuplicateKey(raw) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 同じ object に、同じ key が2回在る")
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(outer["Response"], &body); err != nil || body == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": Response が object でない")
	}

	token, ok := body["NextToken"]
	delete(body, "NextToken")

	if (ok && string(token) != "null") || truncated(body, true) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": 続きの頁が在るか、頁の欄を読めない")
	}

	for key := range body {
		if key != list {
			return nil, xerrors.Wrap(replica.ErrResponse, call+": Response が "+list+" と NextToken のほかの欄を持つ")
		}
	}

	items, ok := body[list]
	if !ok {
		return json.RawMessage("[]"), nil
	}

	if !bytes.HasPrefix(bytes.TrimSpace(items), []byte("[")) {
		return nil, xerrors.Wrap(replica.ErrResponse, call+": "+list+" が配列でない")
	}

	return items, nil
}

// readKeys は、region の顧客管理の鍵のうち、宣言の usecase の tag を持つものを返します。run の tag が複製の project の
// 形に当たらない鍵は run を空にして返し、checkResidue が余剰に数える。AWS 管理の鍵は tag を読まない。
func readKeys(aws replica.AWSFunc, d declaration, region string) ([]replicaKey, error) {
	raw, err := aws("kms", "list-keys", "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var listed struct {
		Keys *[]struct {
			KeyID string `json:"KeyId"`
		} `json:"Keys"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil || listed.Keys == nil || len(*listed.Keys) == 0 {
		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-keys")
	}

	var page map[string]json.RawMessage
	if err := json.Unmarshal(raw, &page); err != nil || truncated(page, false) {
		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-keys: 続きの頁が在るか、頁の欄を読めない")
	}

	pattern := d.RunPattern()

	var keys []replicaKey

	for _, k := range *listed.Keys {
		meta, err := replica.DescribeKey(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if meta.Manager != "CUSTOMER" {
			continue
		}

		tags, err := replica.KeyTags(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if tags[replica.UsecaseTagKey] != d.Usecase {
			continue
		}

		run := tags[replica.RunTagKey]
		if !pattern.MatchString(run) {
			run = ""
		}

		keys = append(keys, replicaKey{id: meta.ID, run: run, state: meta.State, multi: meta.Multi, deletion: meta.Deletion})
	}

	return keys, nil
}

// checkPresent は、apply の後に、名前で見分ける種類と鍵の、この run の資源が宣言の数だけ見えることを確かめます（正の対照）。
// 鍵は Enabled のものだけを数える。ID で見分ける種類は checkPresentIDs が確かめる。
func checkPresent(r *replica.Report, d declaration, inv inventory, run string) {
	got := map[string]int{}

	for _, k := range namedKinds(d) {
		got[k.Name] = countPrefix(inv.names(k.Name), k.Lead(run)+"-")
	}

	for _, k := range inv.keys {
		if k.run == run && k.state == "Enabled" {
			got[keyKind]++
		}
	}

	// 親の名前で見分ける種類は、宣言したこの run の親の1つずつが、宣言の数だけ持つ。宣言した親は 0 件から数えるので、合計が
	// 合っていても、偏っているか、宣言に無い親（消えた親を含む）の分で埋まっていれば、どれかの親の数が宣言と違う。宣言に無い親の
	// 分が余るだけなら、合計が宣言を超える。
	uneven := map[string]bool{}

	for _, k := range listedKinds(d) {
		if k.Identity != replica.ByParent {
			continue
		}

		parent, _ := replica.LookupKind(k.Parent)
		per := map[string]int{}

		for _, suffix := range d.Suffixes(k.Parent) {
			per[parent.Lead(run)+"-"+suffix] = 0
		}

		for _, c := range inv.children[k.Name] {
			if strings.HasPrefix(c.parent, parent.Lead(run)+"-") {
				per[c.parent]++
				got[k.Name]++
			}
		}

		for _, n := range per {
			uneven[k.Name] = uneven[k.Name] || n != d.Kinds[k.Name].Count
		}
	}

	for _, t := range d.DeclaredKinds() {
		if _, byID := ec2Calls[t]; byID {
			continue
		}

		want := d.Count(t)

		fields := []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: t}, {Name: "count", Value: strconv.Itoa(got[t])}}

		if got[t] == want && !uneven[t] {
			r.OK("この run の資源が宣言の数だけ見える", fields...)
		} else {
			r.Fail("この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）", fields...)
		}
	}
}

// checkResidue は、destroy の後に、宣言した名前で見分ける種類の資源が残っていないこと、この run の鍵（checkOwnKey）、
// 過去の run の鍵が run ごとに削除待ちの宣言の本数以下で、予定日を過ぎていないことを確かめます。過去の run の記録は
// 読めない（作業ディレクトリは run ごとに作り直す）ので、run ごとの上限は記録の本数ではなく宣言の本数にする。
// keyIDs は記録した鍵で、記録が無ければ空。proven は、この run の正の対照が通ったか（presentPassed）。通っていなければ、
// replica.Kind.EmptyOK の種類の空は数えず、その種類の公開の語を返す（呼び出し元が、判定できないとして終える）。
func checkResidue(r *replica.Report, d declaration, inv inventory, run string, keyIDs []string, now time.Time, proven bool) []string {
	remaining := 0

	var unproven, labels []string

	for _, k := range listedKinds(d) {
		n := inv.listed(k.Name)

		switch {
		case n > 0:
			r.Fail("余剰: 複製の接頭辞の資源が destroy の後に残っている", residueFields(k.Name, "", n)...)

			remaining += n
		case k.EmptyOK && !proven:
			r.Line("⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない", residueFields(k.Name, "", 0))

			unproven = append(unproven, k.Name)
		default:
			labels = append(labels, kindLabels[k.Name])
		}
	}

	if remaining == 0 && len(labels) > 0 {
		r.OK("複製の接頭辞の " + strings.Join(labels, "・") + " は残っていない")
	}

	if _, ok := d.Kinds[keyKind]; !ok {
		return unproven
	}

	var own []replicaKey

	pending := map[string]int{}
	surplus := map[string]int{}
	expired := 0

	unparsed := map[string]int{}

	for _, k := range inv.keys {
		switch {
		case k.run == "":
			unparsed[k.state]++
		case k.run == run:
			own = append(own, k)
		case k.state != keyResidue(d).State:
			surplus[k.state]++
		default:
			pending[k.run]++
			if pending[k.run] > d.Count(keyKind) {
				surplus[k.state]++
			}

			if !k.deletion.After(now) {
				expired++
			}
		}
	}

	checkOwnKey(r, d, own, keyIDs, now)

	for _, state := range slices.Sorted(maps.Keys(surplus)) {
		r.Fail("余剰: 過去の run の鍵が、削除待ちの宣言の本数を超えるか、削除待ちでない", residueFields("kms-key", state, surplus[state])...)
	}

	for _, state := range slices.Sorted(maps.Keys(unparsed)) {
		r.Fail("余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない鍵", residueFields("kms-key", state, unparsed[state])...)
	}

	if expired > 0 {
		r.Fail("過去の run の鍵が、削除の予定日を過ぎて残っている", residueFields("kms-key", keyResidue(d).State, expired)...)
	}

	if len(surplus) == 0 && expired == 0 && len(unparsed) == 0 {
		r.OK("過去の run の鍵は、run ごとに削除待ちの宣言の本数以下で、予定日の前", residueFields("kms-key", keyResidue(d).State, sumValues(pending))...)
	}

	return unproven
}

// checkOwnKey は、この run の鍵が keyIDs の鍵だけで、どれも宣言の状態にあり、削除の予定日が now から宣言の日数の後の
// 窓の内側にあることを確かめます。keyIDs が空（記録が無い）なら、run の tag の鍵が宣言の本数以下であることを受け、
// 見えた鍵をそれぞれ確かめる（apply が鍵の一部を作る前に止まりうる）。
func checkOwnKey(r *replica.Report, d declaration, own []replicaKey, keyIDs []string, now time.Time) {
	if len(keyIDs) == 0 {
		switch {
		case len(own) == 0:
			r.OK("記録が無く、この run の鍵も見えない（apply が鍵を作る前に止まった）", residueFields("kms-key", "", 0)...)

			return
		case len(own) > d.Count(keyKind):
			r.Fail("余剰: 記録が無く、この run の鍵が宣言の本数を超えて残っている", residueFields("kms-key", "", len(own))...)

			return
		}

		for _, k := range own {
			keyIDs = append(keyIDs, k.id)
		}
	}

	others := map[string]int{}

	for _, k := range own {
		if !slices.Contains(keyIDs, k.id) {
			others[k.state]++
		}
	}

	for _, state := range slices.Sorted(maps.Keys(others)) {
		r.Fail("余剰: この run の鍵が、記録した鍵のほかにも残っている", residueFields("kms-key", state, others[state])...)
	}

	failed := false

	for _, id := range keyIDs {
		i := slices.IndexFunc(own, func(k replicaKey) bool { return k.id == id })

		switch {
		case i < 0:
			// destroy は鍵を消さずに削除待ちにするので、記録した鍵が見えないのは、列挙が壊れているか、記録が違う。
			r.Fail("この run の記録した鍵が見えない（期待残存の欠け）", residueFields("kms-key", "", 0)...)
		case own[i].state != keyResidue(d).State:
			r.Fail("余剰: この run の鍵が削除待ちになっていない", residueFields("kms-key", own[i].state, 1)...)
		case !inWindow(d, own[i].deletion, now):
			r.Fail("この run の鍵の削除の予定日が、宣言の日数の窓の外", residueFields("kms-key", own[i].state, 1)...)
		default:
			continue
		}

		failed = true
	}

	if !failed {
		r.OK("この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側", residueFields("kms-key", keyResidue(d).State, len(keyIDs))...)
	}
}

// inWindow は、削除の予定日 deletion が、now から宣言の日数の後の、宣言の時間の窓の内側（端を含む）かを返します。
func inWindow(d declaration, deletion, now time.Time) bool {
	due := now.Add(time.Duration(keyResidue(d).DeletionAfterDays) * 24 * time.Hour)
	tolerance := time.Duration(keyResidue(d).ToleranceHours) * time.Hour

	return !deletion.Before(due.Add(-tolerance)) && !deletion.After(due.Add(tolerance))
}

// kindLabels は、名前で見分ける種類の、固定の文に書く呼び名。
var kindLabels = map[string]string{
	"s3-bucket": "Bucket", "kms-alias": "alias", "iam-role": "role", "log-group": "Log Group", "log-delivery-source": "配送元",
	"log-delivery-destination": "配送先", "metric-alarm": "alarm", "cloudtrail-trail": "trail", topicKind: "topic",
	"iam-policy": "policy", "scheduler-schedule-group": "schedule group", "scheduler-schedule": "schedule",
	"chatbot-slack-channel": "chat の構成", subscriptionKind: "購読", "ecr-repository": "repository",
	"config-recorder": "recorder", "config-delivery-channel": "delivery channel", ruleKind: "rule", targetKind: "rule の target", "sqs-queue": "queue",
}

// namedLabels は、宣言した名前で見分ける種類の、固定の文に書く呼び名を、列挙する順で返します。
func namedLabels(d declaration) []string {
	named := namedKinds(d)
	out := make([]string, 0, len(named))

	for _, k := range named {
		out = append(out, kindLabels[k.Name])
	}

	return out
}

func residueFields(resource, state string, n int) []publicdiag.Field {
	return []publicdiag.Field{
		{Name: "kind", Value: "residue"}, {Name: "resource", Value: resource}, {Name: "state", Value: state}, {Name: "count", Value: strconv.Itoa(n)},
	}
}

func sumValues(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}

	return n
}

func countPrefix(names []string, prefix string) int {
	n := 0

	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}

	return n
}

// checkRecorded は、apply の記録した名前と鍵が、この run の資源として見えることを
// 確かめます（数だけでなく、記録と列挙の2つの経路の名前を突き合わせる。ADR-0702 決定15）。鍵は Enabled のものだけを
// 数える。記録の ID は数えない（checkPresentIDs が照らす）。照らす名前と鍵が記録に1つも無ければ、通った行を出さない。
func checkRecorded(r *replica.Report, d declaration, rec replica.Record, inv inventory, run string) {
	missing := map[string]int{}

	for _, k := range namedKinds(d) {
		missing[k.Name] = countMissing(rec.Resources[k.Name], inv.names(k.Name))
	}

	for _, id := range rec.KeyIDs() {
		if !slices.ContainsFunc(inv.keys, func(k replicaKey) bool { return k.id == id && k.run == run && k.state == "Enabled" }) {
			missing[keyKind]++
		}
	}

	total := 0

	for _, t := range d.DeclaredKinds() {
		if missing[t] > 0 {
			r.Fail("記録した資源が、この run の資源として見えない", residueFields(t, "", missing[t])...)
		}

		total += missing[t]
	}

	recorded := rec.Count()
	for _, k := range idKinds(d) {
		recorded -= len(rec.IDs(k.Name))
	}

	if total == 0 && recorded > 0 {
		r.OK("記録した資源が、すべてこの run の資源として見える", publicdiag.Field{Name: "kind", Value: "residue"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(recorded)})
	}
}

func countMissing(want, got []string) int {
	n := 0

	for _, w := range want {
		if !slices.Contains(got, w) {
			n++
		}
	}

	return n
}

// present は、apply の後の正の対照です。空の一覧を受ける種類（replica.Kind.EmptyOK）を宣言する usecase は、何かを読む前に、
// 結果を 2 で置き直し、前の起動が見た ID の一覧を消す（どちらかに失敗すれば、何も起動せずに replica.ErrPrecondition）。ID で見分ける種類を宣言する usecase は、記録が無ければ、見えたものを出してから
// errUnrecorded にし、確かめがすべて通れば、所属で見分ける種類の見えた ID の一覧を書く（writeObserved）。
func (j *job) present() error {
	// residue は、空の一覧を受ける種類の空を、正の対照の結果と見た ID の一覧で裏づける。列挙の前に、前の起動のものを残さない。
	if declaresEmptyOK(j.decl) {
		observed := filepath.Join(j.o.work, replica.ObservedFile)

		if err := replica.WriteResult(j.d.files(), j.o.work, replica.StepPresent, 2); err != nil {
			// 書き直せない結果は、前の値のまま残る。前の成功を後の residue が読まないよう、結果と一覧を消すことを試みる。
			_ = j.d.remove(filepath.Join(j.o.work, replica.ResultsDir, replica.StepPresent))
			_ = j.d.remove(observed)

			return err
		}

		if err := j.d.remove(observed); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrap(replica.ErrPrecondition, "前の、正の対照が見た ID の一覧を消せません")
		}

		// 結果の 0 は、この宣言と run の region の置き場を見た、という意味でだけ使う。在る file の権限は書き込みが変えないので、消してから書く。
		proven := filepath.Join(j.o.work, provenFile)
		if err := j.d.remove(proven); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrap(replica.ErrPrecondition, "前の、正の対照が見る宣言の指紋を消せません")
		}

		if err := j.d.writeFile(proven, []byte(j.fingerprint()+"\n"), 0o600); err != nil {
			return xerrors.Wrap(replica.ErrPrecondition, "正の対照が見る宣言の指紋を書けません")
		}
	}

	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	// 記録が無ければ、所属の列挙は比べる相手を持たないので、起動しない。
	var vpcs func([]ec2Item) []string
	if found {
		vpcs = memberVPCs(&rec, j.o.run)
	}

	var recorded *replica.Record
	if found {
		recorded = &rec
	}

	sites, err := j.survey(recorded, vpcs)
	if err != nil {
		return err
	}

	for _, s := range sites {
		j.scope(s)
		checkPresent(j.r, s.decl, s.inv, j.o.run)

		if found {
			checkRecorded(j.r, s.decl, *s.rec, s.inv, j.o.run)
		}
	}

	j.r.Scope()

	if !found {
		j.r.Note("apply の記録が無いので、記録した名前との突き合わせをしない")
	}

	inv := home(sites, j.o.region)

	if len(idKinds(j.decl)) == 0 {
		return nil
	}

	if !found {
		noteUnrecorded(j.r, j.decl, inv, j.o.run)

		return errUnrecorded
	}

	observed := checkPresentIDs(j.r, j.decl, rec, inv, j.o.run)

	// 確かめが1つでも落ちたか、行を伏せた run の一覧を、残存の照合の根拠にしない。
	if res := j.r.Result(); errors.Is(res, replica.ErrNG) || errors.Is(res, replica.ErrUnpublishable) {
		return nil
	}

	return j.writeObserved(observed)
}

// residue は、destroy の後の照合（checkResidue・checkResidueIDs）を、記録の鍵 ID と、記録の ID と、正の対照が見た ID で
// 行います。記録が無ければ、この run の鍵を run の tag で照らす。ID で見分ける種類を宣言する usecase は、記録が無ければ、tag の
// 列挙で見つけたこの run の VPC の所属まで列挙し、見つけたものを余剰の行に出してから errUnrecorded にする。
func (j *job) residue() error {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	if !found {
		j.r.Note("apply の記録が無いので、この run の鍵を run の tag で照らす")
	}

	byID := len(idKinds(j.decl)) > 0

	var (
		recorded *replica.Record
		observed map[string][]string
	)

	if found {
		recorded = &rec
	}

	// 所属で見分ける種類を宣言しない usecase は、作業ディレクトリに残った一覧を読まない。
	if found && slices.ContainsFunc(idKinds(j.decl), func(k replica.Kind) bool { return k.Identity == replica.ByMembership }) {
		if observed, _, err = j.readObserved(); err != nil {
			return err
		}
	}

	sites, err := j.survey(recorded, memberVPCs(recorded, j.o.run))
	if err != nil {
		return err
	}

	inv := home(sites, j.o.region)

	var (
		named   map[string][]ec2Item
		unnamed []string
	)

	if found && byID {
		if named, unnamed, err = j.readNamed(rec, observed); err != nil {
			return err
		}
	}

	// 記録は -run と -region に照らして読み、apply は資源を作る前に正の対照の結果を置き直すので、記録が在れば、結果はこの run のものである。
	proven := found && j.presentPassed()

	var unproven []string

	for _, s := range sites {
		var keyIDs []string
		if found {
			keyIDs = s.rec.KeyIDs()
		}

		j.scope(s)
		unproven = append(unproven, checkResidue(j.r, s.decl, s.inv, j.o.run, keyIDs, j.d.now(), proven)...)
	}

	j.r.Scope()

	unproven = append(unproven, checkResidueIDs(j.r, j.decl, recorded, inv, named, unnamed, j.o.run, proven)...)

	switch {
	case byID && !found:
		return errUnrecorded
	case len(unproven) > 0:
		return errUnproven
	}

	return nil
}

type site struct {
	region string
	decl   declaration
	rec    *replica.Record
	inv    inventory
}

// survey は、宣言の置き場（replica.Declaration.Places。run の region が先頭）の1つずつで、そこに落ちる宣言の資源を列挙します。
// どの置き場の列挙の失敗も error で返し、列挙できた置き場だけで照合へ進まない。rec が nil でなければ、置き場ごとの記録を添える。
// vpcs は run の region の列挙にだけ渡す（ID で見分ける種類は、run の region にだけ在る）。
func (j *job) survey(rec *replica.Record, vpcs func([]ec2Item) []string) ([]site, error) {
	var sites []site

	for _, region := range j.decl.Places(j.o.region) {
		s := site{region: region, decl: j.decl.At(region, j.o.region)}

		if rec != nil {
			at := rec.At(j.decl, region)
			s.rec = &at
		}

		var parents func([]ec2Item) []string
		if region == j.o.region {
			parents = vpcs
		}

		var err error
		if s.inv, err = enumerate(j.d.aws, s.decl, region, parents); err != nil {
			return nil, err
		}

		sites = append(sites, s)
	}

	return sites, nil
}

// scope は、これから出す確かめの行に、run の region でない置き場の region を添えます。run の region の行には添えない。
func (j *job) scope(s site) {
	if s.region == j.o.region {
		j.r.Scope()

		return
	}

	j.r.Scope(publicdiag.Field{Name: "region", Value: s.region})
}

// home は、run の region の置き場で列挙した資源を返します。その置き場に落ちる資源が無い宣言は、空の inventory。
func home(sites []site, region string) inventory {
	for _, s := range sites {
		if s.region == region {
			return s.inv
		}
	}

	return inventory{}
}

// declaresEmptyOK は、宣言が、空の一覧を受ける種類（replica.Kind.EmptyOK）を1つでも持つかを返します。
func declaresEmptyOK(d declaration) bool {
	for _, name := range d.DeclaredKinds() {
		if k, _ := replica.LookupKind(name); k.EmptyOK {
			return true
		}
	}

	return false
}

// provenFile は、正の対照（present）が、資源を読む前に書く、宣言と run の region の指紋の、作業ディレクトリからの相対の名前。
const provenFile = "present-declaration.sha256"

// fingerprint は、宣言の全部の欄と run の region の指紋を返します。記録の名前の形は要素の region を含まないので、正の対照の
// 後に要素の region だけを変えた宣言は、記録の検査を通る。残存の照合は、正の対照が同じ宣言と region で列挙したことを、これで照らす。
func (j *job) fingerprint() string {
	raw, err := json.Marshal(struct {
		Declaration declaration
		Region      string
	}{j.decl, j.o.region})
	if err != nil {
		return ""
	}

	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// presentPassed は、空の一覧を受ける種類（replica.Kind.EmptyOK）を宣言する usecase について、この run の正の対照（present）の
// 結果が 0 で、その正の対照が、いまの宣言と run の region で列挙したか（provenFile が fingerprint と同じか）を返します。
// どちらかが無いか、読めないか、違えば false。そういう種類を宣言しない usecase は、どちらも読まずに true。
func (j *job) presentPassed() bool {
	if !declaresEmptyOK(j.decl) {
		return true
	}

	raw, err := j.d.readFile(filepath.Join(j.o.work, replica.ResultsDir, replica.StepPresent))
	if err != nil || strings.TrimSpace(string(raw)) != "0" {
		return false
	}

	seen, err := j.d.readFile(filepath.Join(j.o.work, provenFile))
	want := j.fingerprint()

	return err == nil && want != "" && strings.TrimSpace(string(seen)) == want
}
