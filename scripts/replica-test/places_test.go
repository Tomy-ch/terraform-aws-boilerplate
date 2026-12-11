package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// 同じ種類を run の region と us-east-1 に置き、置き場の決まった種類（us-west-2）と、親の名前で見分ける種類を持つ、テストの宣言。
const spreadJSON = `{"usecase":"ops-notification","name_prefix":"iton","project_max_length":13,"fixture_vars":["permissions_boundary_arn"],
"kinds":{
"sns-topic":{"names":[{"name":"sandbox-ops-notification","output":"topic_name"},
{"name":"sandbox-ops-notification-us-east-1","output":"east_topic_name","region":"us-east-1"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"key_arn","id_output":"key_id"},{"arn_output":"east_key_arn","id_output":"east_key_id","region":"us-east-1"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-ops-notification","output":"alias_name"},
{"name":"sandbox-ops-notification-us-east-1","output":"east_alias_name","region":"us-east-1"}],"delete":"none"},
"iam-role":{"names":[{"name":"sandbox-ops-heartbeat","output":"heartbeat_role_name"},{"name":"sandbox-ops-chat","output":"chat_role_name"}],"delete":"none"},
"iam-policy":{"names":[{"name":"sandbox-ops-chat-read","output":"chat_policy_name"}],"delete":"none"},
"scheduler-schedule-group":{"names":[{"name":"sandbox-ops-heartbeat","output":"group_name"},
{"name":"sandbox-ops-us-east-1","output":"east_group_name","region":"us-east-1"}],"delete":"none"},
"scheduler-schedule":{"names":[{"name":"sandbox-ops-heartbeat","output":"schedule_name"},
{"name":"sandbox-ops-us-east-1","output":"east_schedule_name","region":"us-east-1"}],"delete":"none"},
"chatbot-slack-channel":{"names":[{"name":"sandbox-ops-chat","output":"chat_name"}],"delete":"none"},
"sns-subscription":{"count":1,"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["subscribed"],"destroy":["clean"]}`

const (
	spreadRun  = "iton1a2b3c4d1"
	spreadPast = "iton1a2b3c4c1"
	east       = "us-east-1"
	oregon     = "us-west-2"
	eastKey    = "88888888-8888-4888-8888-888888888888"
	pastEast   = "99999999-9999-4999-8999-999999999999"

	sp        = spreadRun + "-sandbox-ops-"
	homeTopic = sp + "notification"
	eastTopic = sp + "notification-us-east-1"
	homeGroup = sp + "heartbeat"
	eastGroup = sp + "us-east-1"
	chatKey   = "chatbot describe-slack-channel-configurations --region " + oregon + " --output json"
)

var spreadForbidden = []string{spreadRun, spreadPast, "iton", "ops-", eastKey, pastEast}

func topicsKeyIn(r string) string { return "sns list-topics --region " + r + " --output json" }
func subscriptionsKeyIn(r string) string {
	return "sns list-subscriptions --region " + r + " --output json"
}
func aliasesKeyIn(r string) string { return "kms list-aliases --region " + r + " --output json" }
func keysKeyIn(r string) string    { return "kms list-keys --region " + r + " --output json" }
func groupsKeyIn(r string) string {
	return "scheduler list-schedule-groups --region " + r + " --output json"
}

func schedulesKeyIn(group, r string) string {
	return "scheduler list-schedules --group-name=" + group + " --region " + r + " --output json"
}

func spreadDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(spreadJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func topicARN(r, name string) string { return "arn:aws:sns:" + r + ":111111111111:" + name }

func topicsIn(t *testing.T, r string, names ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, n := range names {
		list = append(list, map[string]string{"TopicArn": topicARN(r, n)})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Topics": list})}
}

func subscriptionsIn(t *testing.T, r string, topics ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for i, n := range topics {
		list = append(list, map[string]string{
			"SubscriptionArn": topicARN(r, n) + ":00000000-0000-4000-8000-00000000000" + string(rune('0'+i)), "TopicArn": topicARN(r, n),
			"Protocol": "https", "Endpoint": "https://global.sns-api.chatbot.amazonaws.com", "Owner": "111111111111",
		})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Subscriptions": list})}
}

func spreadTags(run string) map[string]string {
	return map[string]string{"tabp:run": run, "tabp:usecase": "ops-notification"}
}

func spreadRecord() replica.Record {
	keyARN, eastARN := "arn:aws:kms:"+region+":111111111111:key/"+ownKey, "arn:aws:kms:"+east+":111111111111:key/"+eastKey

	return replica.Record{
		Project: spreadRun, Region: region,
		Resources: map[string][]string{
			"sns-topic": {homeTopic, eastTopic}, "kms-key": {keyARN, eastARN},
			"kms-alias": {"alias/" + homeTopic, "alias/" + eastTopic},
			"iam-role":  {sp + "heartbeat", sp + "chat"}, "iam-policy": {sp + "chat-read"},
			"scheduler-schedule-group": {homeGroup, eastGroup}, "scheduler-schedule": {homeGroup, eastGroup},
			"chatbot-slack-channel": {sp + "chat"}, "sns-subscription": {},
		},
		Outputs: map[string]string{
			"topic_name": homeTopic, "east_topic_name": eastTopic, "key_arn": keyARN, "key_id": ownKey, "east_key_arn": eastARN, "east_key_id": eastKey,
			"alias_name": "alias/" + homeTopic, "east_alias_name": "alias/" + eastTopic,
			"heartbeat_role_name": sp + "heartbeat", "chat_role_name": sp + "chat", "chat_policy_name": sp + "chat-read",
			"group_name": homeGroup, "east_group_name": eastGroup, "schedule_name": homeGroup, "east_schedule_name": eastGroup, "chat_name": sp + "chat",
		},
	}
}

// spreadApplied は、apply の直後の宣言どおりの応答。どの一覧も、常駐の資源（接頭辞の外の名前）を1つ持つ。
func spreadApplied(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := map[string]replicatest.Result{
		topicsKeyIn(region):               topicsIn(t, region, "tabp-sandbox-ops-notification", homeTopic),
		topicsKeyIn(east):                 topicsIn(t, east, "tabp-sandbox-ops-notification-us-east-1", eastTopic),
		subscriptionsKeyIn(region):        subscriptionsIn(t, region, "tabp-sandbox-ops-notification", homeTopic),
		subscriptionsKeyIn(east):          subscriptionsIn(t, east, "tabp-sandbox-ops-notification-us-east-1", eastTopic),
		aliasesKeyIn(region):              names(t, "Aliases", "AliasName", "alias/aws/sns", "alias/"+homeTopic),
		aliasesKeyIn(east):                names(t, "Aliases", "AliasName", "alias/aws/sns", "alias/"+eastTopic),
		keysKeyIn(region):                 listKeys(t, ownKey, residentKey),
		keysKeyIn(east):                   listKeys(t, eastKey),
		"iam list-roles":                  names(t, "Roles", "RoleName", "tabp-sandbox-ops-chat", sp+"heartbeat", sp+"chat"),
		"iam list-policies":               names(t, "Policies", "PolicyName", "tabp-sandbox-ops-chat-read", sp+"chat-read"),
		groupsKeyIn(region):               names(t, "ScheduleGroups", "Name", "default", "tabp-sandbox-ops-heartbeat", homeGroup),
		groupsKeyIn(east):                 names(t, "ScheduleGroups", "Name", "default", eastGroup),
		schedulesKeyIn(homeGroup, region): names(t, "Schedules", "Name", homeGroup),
		schedulesKeyIn(eastGroup, east):   names(t, "Schedules", "Name", eastGroup),
		chatKey:                           names(t, "SlackChannelConfigurations", "ConfigurationName", "tabp-sandbox-ops-chat", sp+"chat"),
		// schedule は、region の全部の group の中を読む。ここに無い group の中は、常駐の schedule だけを持つ。
		"scheduler list-schedules": names(t, "Schedules", "Name", "tabp-sandbox-ops-heartbeat"),
	}

	key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))
	key(t, r, eastKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))
	key(t, r, residentKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:bootstrap": "true"})

	return r
}

// spreadDestroyed は、destroy の直後の宣言どおりの応答: 接頭辞の資源は無く、2つの region の鍵が30日後に消える削除待ち。
func spreadDestroyed(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := map[string]replicatest.Result{
		topicsKeyIn(region):        topicsIn(t, region, "tabp-sandbox-ops-notification"),
		topicsKeyIn(east):          topicsIn(t, east, "tabp-sandbox-ops-notification-us-east-1"),
		subscriptionsKeyIn(region): subscriptionsIn(t, region, "tabp-sandbox-ops-notification"),
		subscriptionsKeyIn(east):   subscriptionsIn(t, east, "tabp-sandbox-ops-notification-us-east-1"),
		aliasesKeyIn(region):       names(t, "Aliases", "AliasName", "alias/aws/sns"),
		aliasesKeyIn(east):         names(t, "Aliases", "AliasName", "alias/aws/sns"),
		keysKeyIn(region):          listKeys(t, ownKey, residentKey),
		keysKeyIn(east):            listKeys(t, eastKey, pastEast),
		"iam list-roles":           names(t, "Roles", "RoleName", "tabp-sandbox-ops-chat"),
		"iam list-policies":        names(t, "Policies", "PolicyName", "tabp-sandbox-ops-chat-read"),
		groupsKeyIn(region):        names(t, "ScheduleGroups", "Name", "default", "tabp-sandbox-ops-heartbeat"),
		groupsKeyIn(east):          names(t, "ScheduleGroups", "Name", "default"),
		chatKey:                    names(t, "SlackChannelConfigurations", "ConfigurationName", "tabp-sandbox-ops-chat"),
		"scheduler list-schedules": names(t, "Schedules", "Name", "tabp-sandbox-ops-heartbeat"),
	}

	key(t, r, ownKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), spreadTags(spreadRun))
	key(t, r, eastKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), spreadTags(spreadRun))
	key(t, r, pastEast, "CUSTOMER", "PendingDeletion", now.Add(29*24*time.Hour), spreadTags(spreadPast))
	key(t, r, residentKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:bootstrap": "true"})

	return r
}

func spreadHarness(t *testing.T, responses map[string]replicatest.Result) *harness {
	t.Helper()

	h := newHarness(t, responses)
	h.fs.Files["decl.json"] = []byte(spreadJSON)

	return h
}

// spreadProven は、この run の記録と、正の対照の結果 0 を置く。
func (h *harness) spreadProven(t *testing.T) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, spreadRecord()))
	h.fs.Files[filepath.Join(work, replica.ResultsDir, replica.StepPresent)] = []byte("0\n")
	h.fs.Files[provenPath] = fingerprintOf(spreadDecl(t), region)

	return h
}

func spreadOpts(mode, runRegion string) options {
	return options{mode: mode, decl: "decl.json", region: runRegion, run: spreadRun, work: work}
}

func runSpread(t *testing.T, h *harness, mode string, step func(j *job) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	j := newJob(spreadOpts(mode, region), spreadDecl(t), h.d, &out)
	err := step(j)
	replicatest.AssertPublic(t, out.String(), append(spreadForbidden, forbidden...)...)

	return out.String(), err, j.r.Result()
}

// calledRegions は、偽の aws が受けた呼び出しのうち、最初の2語が call のものの --region の値を、呼ばれた順で返す。
func calledRegions(f *replicatest.FakeAWS, call string) []string {
	var regions []string

	for _, args := range f.CallArgs {
		if strings.Join(args[:2], " ") != call {
			continue
		}

		if i := slices.Index(args, "--region"); i >= 0 {
			regions = append(regions, args[i+1])
		} else {
			regions = append(regions, "")
		}
	}

	return regions
}

func Test_listedKinds(t *testing.T) {
	t.Parallel()

	names := func(d declaration) []string {
		var out []string
		for _, k := range listedKinds(d) {
			out = append(out, k.Name)
		}

		return out
	}

	t.Run("名前で見分ける種類と、親の名前で見分ける種類を、種類の表の順で返す（鍵は返さない）", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{
			"kms-alias", "iam-role", "sns-topic", "iam-policy", "scheduler-schedule-group", "scheduler-schedule", "chatbot-slack-channel", "sns-subscription",
		}, names(spreadDecl(t)))
		assert.Equal(t, []string{"events-rule", "events-target", "sqs-queue"}, names(eventsDecl(t)))
	})

	t.Run("親の名前で見分ける種類を宣言しなければ、名前で見分ける種類と同じ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"s3-bucket", "kms-alias", "iam-role"}, names(testDecl(t)))
		assert.Equal(t, []string{"sns-topic"}, names(networkDecl(t)))
	})
}

func Test_inventory_listed(t *testing.T) {
	t.Parallel()

	inv := inventory{
		topics: []string{"a", "b"}, rules: []string{"r"}, schedules: []string{"s"},
		children: map[string][]child{subscriptionKind: parentsOf("a", "a", "b"), targetKind: {{parent: "r", id: "t"}}},
	}

	t.Run("名前で見分ける種類は名前の数を返し、鍵は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 2, inv.listed("sns-topic"))
		assert.Equal(t, 1, inv.listed("events-rule"))
		assert.Equal(t, 1, inv.listed("scheduler-schedule"))
		assert.Zero(t, inv.listed("iam-policy"))
		assert.Zero(t, inv.listed("kms-key"))
	})

	t.Run("親の名前で見分ける種類は、購読と target を別に数える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 3, inv.listed("sns-subscription"))
		assert.Equal(t, 1, inv.listed("events-target"))
	})

	t.Run("子の表が nil なら 0", func(t *testing.T) {
		t.Parallel()

		assert.Zero(t, inventory{}.listed("events-target"))
	})
}

// 種類の表に親の名前で見分ける種類を足して、driver の対応を足し忘れると、その種類を列挙しないまま「残っていない」と読む。
func Test_parentKindsCoverTable(t *testing.T) {
	t.Parallel()

	parents := map[string]string{}

	for _, k := range replica.Kinds() {
		if k.Identity != replica.ByParent {
			continue
		}

		parents[k.Name] = k.Parent

		assert.Contains(t, childListers, k.Name)
		assert.NotEmpty(t, kindLabels[k.Name])
	}

	assert.Equal(t, map[string]string{subscriptionKind: topicKind, targetKind: ruleKind}, parents)
	assert.Len(t, childListers, len(parents))

	for _, k := range replica.Kinds() {
		if k.Identity == replica.ByName {
			assert.NotEmpty(t, kindLabels[k.Name], k.Name)
		}
	}
}

func Test_topicName(t *testing.T) {
	t.Parallel()

	t.Run("この region の topic の ARN から、名前を返す", func(t *testing.T) {
		t.Parallel()

		name, ok := topicName(topicARN(east, eastTopic), east)
		require.True(t, ok)
		assert.Equal(t, eastTopic, name)
	})

	for name, arn := range map[string]string{
		"別の region":     topicARN(region, homeTopic),
		"欄が7つ（購読の ARN）": topicARN(east, eastTopic) + ":00000000-0000-4000-8000-000000000000",
		"sns でない":       "arn:aws:sqs:" + east + ":111111111111:" + eastTopic,
		"partition の外":  "arn:aws-x:sns:" + east + ":111111111111:" + eastTopic,
		"アカウントの形":       "arn:aws:sns:" + east + ":1111:" + eastTopic,
		"名前が文法の外":       "arn:aws:sns:" + east + ":111111111111:a+b",
		"空":             "",
	} {
		t.Run(name+"は受けない", func(t *testing.T) {
			t.Parallel()

			_, ok := topicName(arn, east)
			assert.False(t, ok)
		})
	}
}

func Test_listSubscriptions(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{subscriptionsKeyIn(east): {Out: out}})

		return listSubscriptions(f.Run, "iton", east)
	}

	subID := func(topic, id string) string {
		return `{"SubscriptionArn":"` + topicARN(east, topic) + `:` + id + `","TopicArn":"` + topicARN(east, topic) + `"}`
	}
	sub := func(topic string) string { return subID(topic, "x") }

	t.Run("接頭辞で始まる名前の topic への購読を、1件ごとの topic の名前で返す（同じ topic に2件なら2つ）", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Subscriptions":[`+sub("tabp-x")+`,`+subID(eastTopic, "a")+`,`+subID(eastTopic, "b")+`,`+sub(spreadPast+"-y")+`,`+sub("x-"+eastTopic)+`]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{eastTopic, eastTopic, spreadPast + "-y"}, got)
	})

	t.Run("確認待ちの購読は、同じ語が重なっても、1件ずつ数える", func(t *testing.T) {
		t.Parallel()

		pending := `{"SubscriptionArn":"PendingConfirmation","TopicArn":"` + topicARN(east, eastTopic) + `"}`

		got, err := list(t, `{"Subscriptions":[`+pending+`,`+pending+`]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{eastTopic, eastTopic}, got)
	})

	t.Run("確認待ちの購読（SubscriptionArn が ARN でない）も数える", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Subscriptions":[{"SubscriptionArn":"PendingConfirmation","TopicArn":"`+topicARN(east, eastTopic)+`"}]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{eastTopic}, got)
	})

	t.Run("空の一覧は、空で返す", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Subscriptions":[]}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, out := range map[string]string{
		"JSON でない":                `x`,
		"Subscriptions が無い":       `{}`,
		"Subscriptions が null":    `{"Subscriptions":null}`,
		"Subscriptions が配列でない":    `{"Subscriptions":{}}`,
		"続きの頁":                    `{"Subscriptions":[],"NextToken":"t"}`,
		"続きの頁の欄が null":            `{"Subscriptions":[],"NextToken":null}`,
		"TopicArn が無い":            `{"Subscriptions":[{"SubscriptionArn":"x"}]}`,
		"SubscriptionArn が無い":     `{"Subscriptions":[{"TopicArn":"` + topicARN(east, eastTopic) + `"}]}`,
		"SubscriptionArn が空":      `{"Subscriptions":[{"SubscriptionArn":"","TopicArn":"` + topicARN(east, eastTopic) + `"}]}`,
		"別の region の TopicArn":    `{"Subscriptions":[{"SubscriptionArn":"x","TopicArn":"` + topicARN(region, homeTopic) + `"}]}`,
		"接頭辞の外の名前の、形の外の TopicArn": `{"Subscriptions":[{"SubscriptionArn":"x","TopicArn":"arn:aws:sns:` + east + `:111111111111:tabp+x"}]}`,
		"同じ key が2回":              `{"Subscriptions":[],"Subscriptions":[` + sub(eastTopic) + `]}`,
		"同じ SubscriptionArn の要素が2つ（1件を2件に数えない）":    `{"Subscriptions":[` + sub(eastTopic) + `,` + sub(eastTopic) + `]}`,
		"接頭辞の外の topic の、同じ SubscriptionArn の要素が2つ": `{"Subscriptions":[` + sub("tabp-x") + `,` + sub("tabp-x") + `]}`,
		"要素の中の TopicArn が2回":                       `{"Subscriptions":[{"SubscriptionArn":"x","TopicArn":"` + topicARN(east, "tabp-x") + `","TopicArn":"` + topicARN(east, eastTopic) + `"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{subscriptionsKeyIn(east): rejected("AuthorizationError", "ListSubscriptions")})

		_, err := listSubscriptions(f.Run, "iton", east)

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
	})
}

func Test_listScheduleGroups(t *testing.T) {
	t.Parallel()

	t.Run("region の group の名前のうち、接頭辞で始まるものを返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{groupsKeyIn(east): names(t, "ScheduleGroups", "Name", "default", eastGroup, "x-"+eastGroup)})

		got, err := listScheduleGroups(f.Run, "iton", east)
		require.NoError(t, err)
		assert.Equal(t, []string{eastGroup}, got)
	})

	for name, out := range map[string]string{"ScheduleGroups が無い": `{}`, "続きの頁": `{"ScheduleGroups":[],"NextToken":"t"}`, "Name が無い": `{"ScheduleGroups":[{}]}`} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{groupsKeyIn(east): {Out: out}})

			_, err := listScheduleGroups(f.Run, "iton", east)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_listers_spread(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)
	kind := func(name string) replica.Kind {
		k, ok := replica.LookupKind(name)
		require.True(t, ok)

		return k
	}

	t.Run("schedule は、region の全部の group の中を読み、名前が接頭辞で始まるものを返す（group の名前では絞らない）", func(t *testing.T) {
		t.Parallel()

		other := spreadPast + "-sandbox-ops-us-east-1"
		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			groupsKeyIn(east):               names(t, "ScheduleGroups", "Name", "default", eastGroup, other),
			schedulesKeyIn("default", east): names(t, "Schedules", "Name", "tabp-heartbeat", sp+"stray"),
			schedulesKeyIn(eastGroup, east): names(t, "Schedules", "Name", sp+"first", sp+"second", "tabp-in-replica-group"),
			schedulesKeyIn(other, east):     names(t, "Schedules", "Name"),
		})

		got, err := listers["scheduler-schedule"](f.Run, d, kind("scheduler-schedule"), east, &inventory{})
		require.NoError(t, err)
		assert.Equal(t, []string{"default/" + sp + "stray", sp + "first", sp + "second"}, got,
			"group の名前でなく schedule の名前を返し、接頭辞の外の group の中のものは group の名前を頭に付ける")
		assert.Equal(t, []string{groupsKeyIn(east), schedulesKeyIn("default", east), schedulesKeyIn(eastGroup, east), schedulesKeyIn(other, east)}, f.Calls)
	})

	t.Run("schedule は、group が1つも無ければ、空で返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{groupsKeyIn(east): names(t, "ScheduleGroups", "Name")})

		got, err := listers["scheduler-schedule"](f.Run, d, kind("scheduler-schedule"), east, &inventory{})
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Equal(t, []string{groupsKeyIn(east)}, f.Calls)
	})

	t.Run("schedule は、group の列挙が拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{groupsKeyIn(east): rejected("AccessDeniedException", "ListScheduleGroups")})
		_, err := listers["scheduler-schedule"](f.Run, d, kind("scheduler-schedule"), east, &inventory{})

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
		assert.Equal(t, "scheduler list-schedule-groups", ae.Call)
	})

	t.Run("schedule は、先の group が読めても、次の group の中に続きの頁が在れば replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			groupsKeyIn(east):               names(t, "ScheduleGroups", "Name", "default", eastGroup),
			schedulesKeyIn("default", east): names(t, "Schedules", "Name", sp+"stray"),
			schedulesKeyIn(eastGroup, east): {Out: `{"Schedules":[],"NextToken":"t"}`},
		})

		got, err := listers["scheduler-schedule"](f.Run, d, kind("scheduler-schedule"), east, &inventory{})
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Nil(t, got)
	})

	t.Run("同じ key が2回在る応答は、後の値で空と読まずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam list-policies": {Out: `{"Policies":[{"PolicyName":"` + sp + `chat-read"}],"Policies":[]}`}})

		_, err := listers["iam-policy"](f.Run, d, kind("iam-policy"), region, &inventory{})
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("managed policy は、顧客管理のものだけを、region を渡さずに読む", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam list-policies": names(t, "Policies", "PolicyName", "tabp-x", sp+"chat-read")})

		got, err := listers["iam-policy"](f.Run, d, kind("iam-policy"), region, &inventory{})
		require.NoError(t, err)
		assert.Equal(t, []string{sp + "chat-read"}, got)
		assert.Equal(t, []string{"iam list-policies --scope Local --output json"}, f.Calls)
	})

	t.Run("chat の構成は、渡された region で読む", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{chatKey: names(t, "SlackChannelConfigurations", "ConfigurationName", "tabp-x", sp+"chat")})

		got, err := listers["chatbot-slack-channel"](f.Run, d, kind("chatbot-slack-channel"), oregon, &inventory{})
		require.NoError(t, err)
		assert.Equal(t, []string{sp + "chat"}, got)
	})
}

func Test_job_survey(t *testing.T) {
	t.Parallel()

	survey := func(t *testing.T, h *harness, runRegion string, rec *replica.Record) ([]site, error) {
		t.Helper()

		var out bytes.Buffer

		return newJob(spreadOpts("present", runRegion), spreadDecl(t), h.d, &out).survey(rec, nil)
	}

	t.Run("宣言の置き場の1つずつで、そこに落ちる種類だけを、その region で列挙する", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadApplied(t))
		rec := spreadRecord()

		sites, err := survey(t, h, region, &rec)
		require.NoError(t, err)
		require.Len(t, sites, 3)

		assert.Equal(t, []string{region, east, oregon}, []string{sites[0].region, sites[1].region, sites[2].region})
		assert.Equal(t, []string{homeTopic}, sites[0].inv.topics)
		assert.Equal(t, []string{eastTopic}, sites[1].inv.topics)
		assert.Equal(t, parentsOf(eastTopic), sites[1].inv.children[subscriptionKind])
		assert.Equal(t, []string{sp + "chat"}, sites[2].inv.chatConfigurations)
		assert.Nil(t, sites[1].inv.roles, "global の種類は run の region の置き場でだけ列挙する")
		assert.Equal(t, []string{eastTopic}, sites[1].rec.Resources["sns-topic"])
		assert.Equal(t, []string{eastKey}, sites[1].rec.KeyIDs())

		// 呼ばれた region の集合を、列挙を組む経路と別に、呼び出しの記録から数える。
		for _, call := range []string{"sns list-topics", "sns list-subscriptions", "kms list-aliases", "kms list-keys"} {
			assert.Equal(t, []string{region, east}, calledRegions(h.aws, call), call)
		}

		assert.Equal(t, []string{region, region, east, east}, calledRegions(h.aws, "scheduler list-schedule-groups"), "group の種類と schedule の種類が1回ずつ")
		assert.Equal(t, []string{oregon}, calledRegions(h.aws, "chatbot describe-slack-channel-configurations"), "置き場の決まった種類は、run の region で呼ばない")
		assert.Equal(t, []string{""}, calledRegions(h.aws, "iam list-roles"))
		assert.Equal(t, []string{""}, calledRegions(h.aws, "iam list-policies"))
	})

	t.Run("記録が無ければ、置き場ごとの記録を持たない", func(t *testing.T) {
		t.Parallel()

		sites, err := survey(t, spreadHarness(t, spreadApplied(t)), region, nil)
		require.NoError(t, err)

		for _, s := range sites {
			assert.Nil(t, s.rec, s.region)
		}
	})

	t.Run("run の region が us-east-1 なら、2つの region の要素を1つの置き場で1回ずつ列挙する", func(t *testing.T) {
		t.Parallel()

		r := map[string]replicatest.Result{
			topicsKeyIn(east):          topicsIn(t, east, homeTopic, eastTopic),
			subscriptionsKeyIn(east):   subscriptionsIn(t, east, homeTopic, eastTopic),
			aliasesKeyIn(east):         names(t, "Aliases", "AliasName", "alias/aws/sns", "alias/"+homeTopic, "alias/"+eastTopic),
			keysKeyIn(east):            listKeys(t, ownKey, eastKey),
			"iam list-roles":           names(t, "Roles", "RoleName", "tabp-x"),
			"iam list-policies":        names(t, "Policies", "PolicyName", "tabp-x"),
			groupsKeyIn(east):          names(t, "ScheduleGroups", "Name", "default"),
			chatKey:                    names(t, "SlackChannelConfigurations", "ConfigurationName"),
			"scheduler list-schedules": names(t, "Schedules", "Name"),
		}
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))
		key(t, r, eastKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))

		h := spreadHarness(t, r)

		sites, err := survey(t, h, east, nil)
		require.NoError(t, err)
		require.Len(t, sites, 2)
		assert.Equal(t, []string{homeTopic, eastTopic}, sites[0].inv.topics)
		assert.Len(t, sites[0].inv.keys, 2)
		assert.Equal(t, 2, sites[0].decl.Count("sns-subscription"))
		assert.Equal(t, []string{east}, calledRegions(h.aws, "sns list-topics"))
	})

	for name, c := range map[string]struct {
		key    string
		result replicatest.Result
	}{
		"us-east-1 の topic の列挙の拒否":     {topicsKeyIn(east), rejected("AuthorizationError", "ListTopics")},
		"us-east-1 の購読の応答に続きの頁":        {subscriptionsKeyIn(east), replicatest.Result{Out: `{"Subscriptions":[],"NextToken":"t"}`}},
		"us-east-1 の鍵の一覧が空":            {keysKeyIn(east), listKeys(t)},
		"us-west-2 の chat の構成の列挙の拒否":   {chatKey, rejected("AccessDeniedException", "DescribeSlackChannelConfigurations")},
		"us-west-2 の chat の構成の応答に欄が無い": {chatKey, replicatest.Result{Out: `{}`}},
	} {
		t.Run(name+"なら、ほかの置き場が読めても error で返し、置き場を1つも返さない", func(t *testing.T) {
			t.Parallel()

			r := spreadApplied(t)
			r[c.key] = c.result

			sites, err := survey(t, spreadHarness(t, r), region, nil)
			require.Error(t, err)
			assert.Nil(t, sites)
		})
	}

	t.Run("region を書かない宣言は、run の region の1つの置き場で、元の宣言のまま列挙する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t))

		var out bytes.Buffer

		j := h.job(t, awsOpts("residue"), &out)

		sites, err := j.survey(nil, nil)
		require.NoError(t, err)
		require.Len(t, sites, 1)
		assert.Equal(t, region, sites[0].region)
		assert.Equal(t, j.decl, sites[0].decl)
	})
}

func Test_job_scope(t *testing.T) {
	t.Parallel()

	line := func(t *testing.T, s site) string {
		t.Helper()

		var out bytes.Buffer

		j := newJob(spreadOpts("present", region), spreadDecl(t), deps{}, &out)
		j.scope(s)
		j.r.OK("確かめた", residueFields("sns-topic", "", 1)...)

		return out.String()
	}

	t.Run("run の region でない置き場の行に、region を添える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n", line(t, site{region: east}))
	})

	t.Run("run の region の行には添えず、前の置き場の欄を外す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		j := newJob(spreadOpts("present", region), spreadDecl(t), deps{}, &out)
		j.scope(site{region: oregon})
		j.scope(site{region: region})
		j.r.OK("確かめた", residueFields("sns-topic", "", 1)...)

		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=sns-topic; count=1\n", out.String())
	})
}

func Test_home(t *testing.T) {
	t.Parallel()

	sites := []site{{region: region, inv: inventory{topics: []string{"a"}}}, {region: east, inv: inventory{topics: []string{"b"}}}}

	assert.Equal(t, []string{"a"}, home(sites, region).topics)
	assert.Equal(t, []string{"b"}, home(sites, east).topics)
	assert.Equal(t, inventory{}, home(sites, oregon), "run の region に資源が落ちない宣言")
	assert.Equal(t, inventory{}, home(nil, region))
}

func Test_job_present_places(t *testing.T) {
	t.Parallel()

	recorded := func(t *testing.T, r map[string]replicatest.Result) *harness {
		t.Helper()

		return spreadHarness(t, r).withRecord(t, spreadRecord())
	}

	const (
		seen    = "✅ この run の資源が宣言の数だけ見える\n"
		differs = "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n"
	)

	t.Run("どの置き場にも宣言の数だけ見えれば通し、run の region でない置き場の行は region を名指す", func(t *testing.T) {
		t.Parallel()

		out, err, res := runSpread(t, recorded(t, spreadApplied(t)), "present", (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)

		assert.Contains(t, out, seen+"診断: kind=residue; resource=sns-topic; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=kms-key; region=us-east-1; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=sns-subscription; region=us-east-1; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=scheduler-schedule; region=us-east-1; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=chatbot-slack-channel; region=us-west-2; count=1\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=iam-role; count=2\n")
		assert.Contains(t, out, "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; region=us-east-1; count=5\n")
		assert.Equal(t, 8+6+1, strings.Count(out, seen), "run の region 8 種類・us-east-1 6 種類・us-west-2 1 種類")
		assert.NotContains(t, out, "❌")
	})

	t.Run("us-east-1 の列挙にこの run の資源が無ければ、run の region に見えていても NG", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[topicsKeyIn(east)] = topicsIn(t, east, "tabp-sandbox-ops-notification-us-east-1")

		out, err, res := runSpread(t, recorded(t, r), "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, differs+"診断: kind=residue; resource=sns-topic; region=us-east-1; count=0\n")
		assert.Contains(t, out, seen+"診断: kind=residue; resource=sns-topic; count=1\n")
		assert.Contains(t, out, "❌ 記録した資源が、この run の資源として見えない\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n")
	})

	t.Run("us-east-1 に置くはずの資源が run の region に作られていれば、両方の置き場で NG", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[topicsKeyIn(region)] = topicsIn(t, region, "tabp-sandbox-ops-notification", homeTopic, eastTopic)
		r[topicsKeyIn(east)] = topicsIn(t, east, "tabp-sandbox-ops-notification-us-east-1")

		out, err, res := runSpread(t, recorded(t, r), "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, differs+"診断: kind=residue; resource=sns-topic; count=2\n")
		assert.Contains(t, out, differs+"診断: kind=residue; resource=sns-topic; region=us-east-1; count=0\n")
	})

	t.Run("置き場の決まった種類が、その置き場に無ければ NG", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[chatKey] = names(t, "SlackChannelConfigurations", "ConfigurationName", "tabp-sandbox-ops-chat")

		out, err, res := runSpread(t, recorded(t, r), "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, differs+"診断: kind=residue; resource=chatbot-slack-channel; region=us-west-2; count=0\n")
	})

	for name, c := range map[string]struct {
		topics []string
		count  string
	}{
		"購読が無い":       {[]string{"tabp-sandbox-ops-notification-us-east-1"}, "0"},
		"購読が宣言の数より多い": {[]string{eastTopic, eastTopic}, "2"},
	} {
		t.Run("この run の topic の"+name+"なら NG", func(t *testing.T) {
			t.Parallel()

			r := spreadApplied(t)
			r[subscriptionsKeyIn(east)] = subscriptionsIn(t, east, c.topics...)

			out, err, res := runSpread(t, recorded(t, r), "present", (*job).present)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, differs+"診断: kind=residue; resource=sns-subscription; region=us-east-1; count="+c.count+"\n")
			assert.Contains(t, out, seen+"診断: kind=residue; resource=sns-subscription; count=1\n", "run の region の購読は宣言どおり")
		})
	}

	t.Run("記録が無ければ、置き場が幾つでも、突き合わせをしないことを1回だけ出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := runSpread(t, spreadHarness(t, spreadApplied(t)), "present", (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 1, strings.Count(out, "⚠️ apply の記録が無いので、記録した名前との突き合わせをしない\n"))
		assert.NotContains(t, out, "記録した資源が")
	})

	t.Run("どこかの置き場の列挙が失敗すれば、確かめの行を1つも出さずに error", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[subscriptionsKeyIn(east)] = rejected("AuthorizationError", "ListSubscriptions")

		out, err, _ := runSpread(t, recorded(t, r), "present", (*job).present)
		require.Error(t, err)
		assert.NotContains(t, out, "✅")
	})
}

// 合計は宣言の数でも、親ごとの数が偏っていれば、宣言どおりでない。
func Test_checkPresent_parent(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t).At(east, east)
	base := inventory{
		topics: []string{homeTopic, eastTopic}, aliases: []string{"alias/" + homeTopic, "alias/" + eastTopic},
		scheduleGroups: []string{homeGroup, eastGroup}, schedules: []string{homeGroup, eastGroup},
		roles: []string{sp + "heartbeat", sp + "chat"}, policies: []string{sp + "chat-read"},
		keys: []replicaKey{{id: ownKey, run: spreadRun, state: "Enabled"}, {id: eastKey, run: spreadRun, state: "Enabled"}},
	}

	check := func(t *testing.T, subscriptions ...string) (string, error) {
		t.Helper()

		inv := base
		inv.children = map[string][]child{subscriptionKind: parentsOf(subscriptions...)}

		var out bytes.Buffer

		r := replica.NewReport(&out)
		checkPresent(r, d, inv, spreadRun)

		return out.String(), r.Result()
	}

	t.Run("親の1つずつが宣言の数だけ持てば通す（ほかの run の親の購読は数えない）", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, homeTopic, eastTopic, spreadPast+"-sandbox-ops-notification")
		require.NoError(t, err)
		assert.Contains(t, out, "診断: kind=residue; resource=sns-subscription; count=2\n")
	})

	t.Run("合計が宣言の数でも、1つの親に偏っていれば NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, eastTopic, eastTopic)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=sns-subscription; count=2\n")
	})
}

func Test_job_residue_places(t *testing.T) {
	t.Parallel()

	proven := func(t *testing.T, r map[string]replicatest.Result) *harness {
		t.Helper()

		return spreadHarness(t, r).spreadProven(t)
	}

	const remains = "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n"

	t.Run("どの置き場にも残りが無く、2つの region の鍵が削除待ちなら通す", func(t *testing.T) {
		t.Parallel()

		h := proven(t, spreadDestroyed(t))

		out, err, res := runSpread(t, h, "residue", (*job).residue)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 複製の接頭辞の alias・role・topic・policy・schedule group・schedule・購読 は残っていない\n")
		assert.Contains(t, out, "✅ 複製の接頭辞の alias・topic・schedule group・schedule・購読 は残っていない\n診断: region=us-east-1\n")
		assert.Contains(t, out, "✅ 複製の接頭辞の chat の構成 は残っていない\n診断: region=us-west-2\n")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側\n診断: kind=residue; resource=kms-key; state=PendingDeletion; region=us-east-1; count=1\n")
		assert.Contains(t, out, "✅ 過去の run の鍵は、run ごとに削除待ちの宣言の本数以下で、予定日の前\n診断: kind=residue; resource=kms-key; state=PendingDeletion; region=us-east-1; count=1\n")
		assert.NotContains(t, out, "❌")
		assert.Equal(t, []string{region, east}, calledRegions(h.aws, "sns list-subscriptions"))
		assert.Equal(t, []string{oregon}, calledRegions(h.aws, "chatbot describe-slack-channel-configurations"))
	})

	for name, c := range map[string]struct {
		key    string
		result func(t *testing.T) replicatest.Result
		line   string
	}{
		"us-east-1 の topic": {
			topicsKeyIn(east), func(t *testing.T) replicatest.Result { return topicsIn(t, east, eastTopic) },
			"診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n",
		},
		"us-east-1 の、過去の run の schedule group": {
			groupsKeyIn(east), func(t *testing.T) replicatest.Result {
				return names(t, "ScheduleGroups", "Name", "default", spreadPast+"-sandbox-ops-us-east-1")
			},
			"診断: kind=residue; resource=scheduler-schedule-group; region=us-east-1; count=1\n",
		},
		"topic が消えた後に残った、us-east-1 の購読": {
			subscriptionsKeyIn(east), func(t *testing.T) replicatest.Result { return subscriptionsIn(t, east, eastTopic) },
			"診断: kind=residue; resource=sns-subscription; region=us-east-1; count=1\n",
		},
		"us-west-2 の chat の構成": {
			chatKey, func(t *testing.T) replicatest.Result {
				return names(t, "SlackChannelConfigurations", "ConfigurationName", sp+"chat")
			},
			"診断: kind=residue; resource=chatbot-slack-channel; region=us-west-2; count=1\n",
		},
		"run の region の managed policy": {
			"iam list-policies", func(t *testing.T) replicatest.Result { return names(t, "Policies", "PolicyName", sp+"chat-read") },
			"診断: kind=residue; resource=iam-policy; count=1\n",
		},
	} {
		t.Run(name+"だけが残っていれば NG で、行が置き場を名指す", func(t *testing.T) {
			t.Parallel()

			r := spreadDestroyed(t)
			r[c.key] = c.result(t)

			if c.key == groupsKeyIn(east) {
				r[schedulesKeyIn(spreadPast+"-sandbox-ops-us-east-1", east)] = names(t, "Schedules", "Name")
			}

			out, err, res := runSpread(t, proven(t, r), "residue", (*job).residue)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, remains+c.line)
			assert.Equal(t, 1, strings.Count(out, remains))
		})
	}

	t.Run("us-east-1 の鍵が削除待ちになっていなければ NG で、run の region の鍵の行は通る", func(t *testing.T) {
		t.Parallel()

		r := spreadDestroyed(t)
		key(t, r, eastKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))

		out, err, res := runSpread(t, proven(t, r), "residue", (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 余剰: この run の鍵が削除待ちになっていない\n診断: kind=residue; resource=kms-key; state=Enabled; region=us-east-1; count=1\n")
		assert.Contains(t, out, "診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
	})

	t.Run("us-east-1 の記録した鍵が、us-east-1 の列挙に見えなければ NG（run の region の鍵で代えない）", func(t *testing.T) {
		t.Parallel()

		r := spreadDestroyed(t)
		r[keysKeyIn(east)] = listKeys(t, pastEast)

		out, err, res := runSpread(t, proven(t, r), "residue", (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の記録した鍵が見えない（期待残存の欠け）\n診断: kind=residue; resource=kms-key; region=us-east-1; count=0\n")
	})

	for name, c := range map[string]struct {
		key    string
		result replicatest.Result
		want   error
	}{
		"us-east-1 の購読の列挙の拒否":     {subscriptionsKeyIn(east), rejected("AuthorizationError", "ListSubscriptions"), nil},
		"us-east-1 の購読の応答に欄が無い":   {subscriptionsKeyIn(east), replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"us-east-1 の topic の続きの頁": {topicsKeyIn(east), replicatest.Result{Out: `{"Topics":[],"NextToken":"t"}`}, replica.ErrResponse},
		"us-east-1 の group の続きの頁": {groupsKeyIn(east), replicatest.Result{Out: `{"ScheduleGroups":[],"NextToken":"t"}`}, replica.ErrResponse},
		"us-west-2 の列挙の拒否":        {chatKey, rejected("AccessDeniedException", "DescribeSlackChannelConfigurations"), nil},
	} {
		t.Run(name+"なら、ほかの置き場が 0 件でも通さない", func(t *testing.T) {
			t.Parallel()

			r := spreadDestroyed(t)
			r[c.key] = c.result

			out, err, _ := runSpread(t, proven(t, r), "residue", (*job).residue)
			require.Error(t, err)

			if c.want != nil {
				require.ErrorIs(t, err, c.want)
			}

			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("正の対照が通っていなければ、どの置き場の空の列挙も数えず errUnproven", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadDestroyed(t)).withRecord(t, spreadRecord())

		out, err, _ := runSpread(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=0\n")
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=chatbot-slack-channel; region=us-west-2; count=0\n")
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=sns-subscription; count=0\n")
		assert.Contains(t, out, "✅ 複製の接頭辞の alias・role は残っていない\n", "空の一覧を受けない種類は、正の対照に依らず数える")
		assert.Contains(t, out, "✅ 複製の接頭辞の alias は残っていない\n診断: region=us-east-1\n")
		assert.NotContains(t, out, "・topic")
		assert.NotContains(t, out, "購読 は残っていない")
		assert.NotContains(t, out, "chat の構成 は残っていない")
	})

	t.Run("記録が無ければ、どの置き場も run の tag と接頭辞で照らし、us-east-1 の残りを出してから errUnproven", func(t *testing.T) {
		t.Parallel()

		r := spreadDestroyed(t)
		r[topicsKeyIn(east)] = topicsIn(t, east, eastTopic)
		key(t, r, eastKey, "CUSTOMER", "Enabled", time.Time{}, spreadTags(spreadRun))

		h := spreadHarness(t, r)

		out, err, res := runSpread(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, errUnproven)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, remains+"診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n")
		assert.Contains(t, out, "❌ 余剰: この run の鍵が削除待ちになっていない\n診断: kind=residue; resource=kms-key; state=Enabled; region=us-east-1; count=1\n")
		assert.Equal(t, []string{region, east}, calledRegions(h.aws, "kms list-keys"))
		assert.Equal(t, 1, strings.Count(out, "⚠️ apply の記録が無いので、この run の鍵を run の tag で照らす\n"))
	})
}

// eastOnlyJSON は、資源が us-east-1 にだけ落ちる（run の region に何も置かない）、テストの宣言。
const eastOnlyJSON = `{"usecase":"ops-notification","name_prefix":"iton","project_max_length":13,"fixture_vars":[],
"kinds":{"sns-topic":{"names":[{"name":"sandbox-ops-notification-us-east-1","output":"east_topic_name","region":"us-east-1"}],"delete":"none"},
"sns-subscription":{"count":1,"delete":"none"}},
"residue":[],"probes":["subscribed"],"destroy":["clean"]}`

func eastOnlyDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(eastOnlyJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func Test_job_leftoversReport_spread(t *testing.T) {
	t.Parallel()

	report := func(t *testing.T, d declaration, runRegion string, responses map[string]replicatest.Result) (*harness, string, string, error) {
		t.Helper()

		h, dir := reportHarness(t, responses)
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, reportFile), []byte("前の報告"), 0o600))

		var out bytes.Buffer

		j := newJob(options{mode: "leftovers-report", decl: "decl.json", region: runRegion, out: dir, resident: residentName}, d, h.d, &out)
		err := j.leftoversReport()

		return h, dir, out.String(), err
	}

	for name, c := range map[string]struct {
		decl func(t *testing.T) declaration
		run  string
	}{
		"置き場が3つの宣言": {spreadDecl, region},
		"run の region が us-east-1 でも、置き場の決まった種類が別の region に在る宣言": {spreadDecl, east},
		"置き場は1つだが、run の region でない宣言":                            {eastOnlyDecl, region},
	} {
		t.Run(name+"は、前の報告を消し、何も起動せずに replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h, dir, _, err := report(t, c.decl(t), c.run, nil)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, h.aws.Calls)

			_, statErr := os.Stat(filepath.Join(dir, reportFile))
			require.ErrorIs(t, statErr, os.ErrNotExist, "拒んだ起動は、前の起動の報告を固定の path に残さない")
		})
	}

	held1 := held{Resource: "sns-subscription", ID: eastTopic, Reason: heldNoDelete}

	read := func(t *testing.T, dir string) leftoversReport {
		t.Helper()

		raw, err := os.ReadFile(filepath.Join(dir, reportFile))
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))

		return got
	}

	t.Run("置き場が run の region の1つなら報告し、topic も購読も在れば、購読を親の名前で消さない余剰に載せて 1", func(t *testing.T) {
		t.Parallel()

		_, dir, out, err := report(t, eastOnlyDecl(t), east, map[string]replicatest.Result{
			topicsKeyIn(east): topicsIn(t, east, eastTopic), subscriptionsKeyIn(east): subscriptionsIn(t, east, "tabp-x", eastTopic),
		})
		require.NoError(t, err)
		assert.Contains(t, out, "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=sns-subscription; count=1\n")
		assert.NotContains(t, out, "⚠️")
		assert.Contains(t, read(t, dir).Undeletable, held1)
	})

	t.Run("topic が消えて購読だけが残っていれば、購読を報告に載せ、topic の空を数えずに errUnproven", func(t *testing.T) {
		t.Parallel()

		_, dir, out, err := report(t, eastOnlyDecl(t), east, map[string]replicatest.Result{
			topicsKeyIn(east): topicsIn(t, east, "tabp-x"), subscriptionsKeyIn(east): subscriptionsIn(t, east, eastTopic),
		})
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=sns-topic; count=0\n")
		assert.NotContains(t, out, "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=sns-subscription; count=0")
		assert.Equal(t, []held{held1}, read(t, dir).Undeletable)
	})

	t.Run("購読だけが空なら、購読の空を数えずに errUnproven", func(t *testing.T) {
		t.Parallel()

		_, _, out, err := report(t, eastOnlyDecl(t), east, map[string]replicatest.Result{
			topicsKeyIn(east): topicsIn(t, east, eastTopic), subscriptionsKeyIn(east): subscriptionsIn(t, east, "tabp-x"),
		})
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=sns-subscription; count=0\n")
		assert.NotContains(t, out, "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=sns-topic; count=0")
	})
}

// keyReads は、偽の aws が受けた call（kms describe-key か list-resource-tags）の、region と鍵の ID の組を、呼ばれた順で返す。
func keyReads(f *replicatest.FakeAWS, call string) [][2]string {
	var out [][2]string

	for _, args := range f.CallArgs {
		if strings.Join(args[:2], " ") != call {
			continue
		}

		out = append(out, [2]string{args[slices.Index(args, "--region")+1], args[slices.Index(args, "--key-id")+1]})
	}

	return out
}

func Test_job_survey_keyRegions(t *testing.T) {
	t.Parallel()

	h := spreadHarness(t, spreadApplied(t))

	var out bytes.Buffer

	sites, err := newJob(spreadOpts("present", region), spreadDecl(t), h.d, &out).survey(nil, nil)
	require.NoError(t, err)
	require.Len(t, sites, 3)
	assert.Equal(t, []string{region, east, oregon}, []string{sites[0].region, sites[1].region, sites[2].region})

	want := [][2]string{{region, ownKey}, {region, residentKey}, {east, eastKey}}
	assert.Equal(t, want, keyReads(h.aws, "kms describe-key"))
	assert.Equal(t, [][2]string{{region, ownKey}, {region, residentKey}, {east, eastKey}}, keyReads(h.aws, "kms list-resource-tags"))
}

// 親の名前で見分ける種類は、宣言した親の集合の1つずつを見る。同じ run の、宣言に無い親の分では埋まらない。
func Test_checkPresent_parentSet(t *testing.T) {
	t.Parallel()

	base := inventory{
		topics: []string{homeTopic, eastTopic}, aliases: []string{"alias/" + homeTopic, "alias/" + eastTopic},
		scheduleGroups: []string{homeGroup, eastGroup}, schedules: []string{homeGroup, eastGroup},
		roles: []string{sp + "heartbeat", sp + "chat"}, policies: []string{sp + "chat-read"},
		keys: []replicaKey{{id: ownKey, run: spreadRun, state: "Enabled"}, {id: eastKey, run: spreadRun, state: "Enabled"}},
	}

	check := func(t *testing.T, count int, subscriptions ...string) (string, error) {
		t.Helper()

		d := spreadDecl(t).At(east, east)
		kd := d.Kinds[subscriptionKind]
		kd.Count = count
		d.Kinds[subscriptionKind] = kd

		inv := base
		inv.children = map[string][]child{subscriptionKind: parentsOf(subscriptions...)}

		var out bytes.Buffer

		r := replica.NewReport(&out)
		checkPresent(r, d, inv, spreadRun)

		return out.String(), r.Result()
	}

	const differs = "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=sns-subscription; count="

	other := sp + "other"

	t.Run("宣言した親の片方の購読が無く、同じ run の宣言に無い親の購読が1件在れば、合計が合っていても NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, 1, homeTopic, other)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"2\n")
	})

	t.Run("宣言した親が揃っていても、同じ run の宣言に無い親の購読が在れば NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, 1, homeTopic, eastTopic, other)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"3\n")
	})

	t.Run("親の1つあたり 2 の宣言は、2 と 2 なら通す", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, 2, homeTopic, eastTopic, homeTopic, eastTopic)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sns-subscription; count=4\n")
	})

	t.Run("親の1つあたり 2 の宣言は、合計が同じ 3 と 1 なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, 2, homeTopic, homeTopic, homeTopic, eastTopic)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"4\n")
	})

	t.Run("親の1つあたり 2 の宣言は、どの親も 1 なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, 2, homeTopic, eastTopic)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"2\n")
	})
}

func Test_job_present_fingerprint(t *testing.T) {
	t.Parallel()

	t.Run("資源を読む前に、宣言と run の region の指紋を、所有者だけが読める file に書く", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadApplied(t)).withRecord(t, spreadRecord())

		_, err, res := runSpread(t, h, "present", (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, string(fingerprintOf(spreadDecl(t), region)), string(h.fs.Files[provenPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[provenPath])
	})

	t.Run("指紋を書けなければ、何も起動せずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadApplied(t)).withRecord(t, spreadRecord())
		h.fs.FailWrite[provenPath] = true

		out, err, _ := runSpread(t, h, "present", (*job).present)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
		assert.Empty(t, out)
	})

	t.Run("指紋は、宣言の要素の region と、run の region のどちらが違っても変わる", func(t *testing.T) {
		t.Parallel()

		moved := spreadDecl(t)
		kd := moved.Kinds[topicKind]
		kd.Names = slices.Clone(kd.Names)
		kd.Names[1].Region = ""
		moved.Kinds[topicKind] = kd

		same := fingerprintOf(spreadDecl(t), region)
		assert.Equal(t, same, fingerprintOf(spreadDecl(t), region))
		assert.NotEqual(t, same, fingerprintOf(moved, region))
		assert.NotEqual(t, same, fingerprintOf(spreadDecl(t), east))
		assert.Len(t, strings.TrimSpace(string(same)), 64)
	})
}

// 記録の名前の形は要素の region を含まないので、正の対照の後に要素の region だけを変えた宣言でも、記録は読める。正の対照が
// 見ていない置き場の空を、前の宣言の結果で「残っていない」と数えない。
func Test_job_residue_declarationChanged(t *testing.T) {
	t.Parallel()

	moved := spreadDecl(t)
	kd := moved.Kinds[topicKind]
	kd.Names = slices.Clone(kd.Names)
	kd.Names[1].Region = ""
	moved.Kinds[topicKind] = kd

	r := spreadDestroyed(t)
	r[topicsKeyIn(east)] = topicsIn(t, east, eastTopic)

	h := spreadHarness(t, r).spreadProven(t)

	var out bytes.Buffer

	j := newJob(spreadOpts("residue", region), moved, h.d, &out)

	require.ErrorIs(t, j.residue(), errUnproven)
	assert.Contains(t, out.String(), "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=sns-topic; count=0\n")
	assert.NotContains(t, out.String(), "・topic")
}

// keyEastJSON は、run の region に空の一覧を受ける種類だけを、us-east-1 に鍵だけを置く、テストの宣言。
const keyEastJSON = `{"usecase":"ops-notification","name_prefix":"iton","project_max_length":13,"fixture_vars":[],
"kinds":{"sns-topic":{"names":[{"name":"sandbox-ops-notification","output":"topic_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"east_key_arn","id_output":"east_key_id","region":"us-east-1"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["subscribed"],"destroy":["clean"]}`

func Test_job_residue_unprovenFirstPlace(t *testing.T) {
	t.Parallel()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(keyEastJSON), nil }, "decl.json")
	require.NoError(t, err)

	eastARN := "arn:aws:kms:" + east + ":111111111111:key/" + eastKey
	rec := replica.Record{
		Project: spreadRun, Region: region,
		Resources: map[string][]string{topicKind: {homeTopic}, "kms-key": {eastARN}},
		Outputs:   map[string]string{"topic_name": homeTopic, "east_key_arn": eastARN, "east_key_id": eastKey},
	}

	r := map[string]replicatest.Result{topicsKeyIn(region): topicsIn(t, region, "tabp-x"), keysKeyIn(east): listKeys(t, eastKey)}
	key(t, r, eastKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), spreadTags(spreadRun))

	run := func(t *testing.T, proven bool) (string, *harness, error) {
		t.Helper()

		h := newHarness(t, r).withRecord(t, rec)
		if proven {
			h.fs.Files[filepath.Join(work, replica.ResultsDir, replica.StepPresent)] = []byte("0\n")
			h.fs.Files[provenPath] = fingerprintOf(d, region)
		}

		var out bytes.Buffer

		j := newJob(spreadOpts("residue", region), d, h.d, &out)
		err := j.residue()

		return out.String(), h, err
	}

	t.Run("鍵だけが落ちる置き場も列挙し、先の置き場だけが未証明なら、後の置き場が通っても errUnproven", func(t *testing.T) {
		t.Parallel()

		out, h, err := run(t, false)
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=sns-topic; count=0\n")
		assert.Contains(t, out, "✅ この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側\n診断: kind=residue; resource=kms-key; state=PendingDeletion; region=us-east-1; count=1\n")
		assert.Equal(t, []string{region}, calledRegions(h.aws, "sns list-topics"))
		assert.Equal(t, []string{east}, calledRegions(h.aws, "kms list-keys"))
	})

	t.Run("正の対照が通っていれば、同じ応答で通る（対照）", func(t *testing.T) {
		t.Parallel()

		out, _, err := run(t, true)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ 複製の接頭辞の topic は残っていない\n")
	})
}

func Test_job_places_more(t *testing.T) {
	t.Parallel()

	const remains = "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n"

	t.Run("present は、記録が無くても、us-east-1 の topic が欠けていれば NG", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[topicsKeyIn(east)] = topicsIn(t, east, "tabp-sandbox-ops-notification-us-east-1")

		out, err, res := runSpread(t, spreadHarness(t, r), "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sns-topic; count=1\n")
		assert.Contains(t, out, "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=0\n")
	})

	t.Run("residue は、親の topic が消えた、過去の run の購読だけが us-east-1 に残っていれば NG", func(t *testing.T) {
		t.Parallel()

		r := spreadDestroyed(t)
		r[subscriptionsKeyIn(east)] = subscriptionsIn(t, east, "tabp-x", spreadPast+"-sandbox-ops-notification-us-east-1")

		out, err, res := runSpread(t, spreadHarness(t, r).spreadProven(t), "residue", (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, remains+"診断: kind=residue; resource=sns-subscription; region=us-east-1; count=1\n")
		assert.Equal(t, 1, strings.Count(out, remains))
	})

	t.Run("residue は、us-east-1 に残った group と、その中の schedule を、別々の件数で出す", func(t *testing.T) {
		t.Parallel()

		past := spreadPast + "-sandbox-ops-us-east-1"
		r := spreadDestroyed(t)
		r[groupsKeyIn(east)] = names(t, "ScheduleGroups", "Name", "default", past)
		r[schedulesKeyIn(past, east)] = names(t, "Schedules", "Name", past, past+"-second")

		out, err, res := runSpread(t, spreadHarness(t, r).spreadProven(t), "residue", (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, remains+"診断: kind=residue; resource=scheduler-schedule-group; region=us-east-1; count=1\n")
		assert.Contains(t, out, remains+"診断: kind=residue; resource=scheduler-schedule; region=us-east-1; count=2\n")
	})

	t.Run("residue は、複製の名前の schedule が、接頭辞の外の group（default）に残っていても NG", func(t *testing.T) {
		t.Parallel()

		r := spreadDestroyed(t)
		r[schedulesKeyIn("default", east)] = names(t, "Schedules", "Name", "tabp-x", spreadPast+"-sandbox-ops-us-east-1")

		out, err, res := runSpread(t, spreadHarness(t, r).spreadProven(t), "residue", (*job).residue)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, remains+"診断: kind=residue; resource=scheduler-schedule; region=us-east-1; count=1\n")
		assert.Equal(t, 1, strings.Count(out, remains))
	})

	for name, c := range map[string]struct {
		key    string
		result replicatest.Result
		call   string
	}{
		"us-east-1 の購読の列挙の拒否":                   {subscriptionsKeyIn(east), rejected("AuthorizationError", "ListSubscriptions"), "sns list-subscriptions"},
		"us-east-1 の、group の中の schedule の列挙の拒否": {schedulesKeyIn("default", east), rejected("AccessDeniedException", "ListSchedules"), "scheduler list-schedules"},
		"us-west-2 の chat の構成の列挙の拒否":            {chatKey, rejected("AccessDeniedException", "DescribeSlackChannelConfigurations"), "chatbot describe-slack-channel-configurations"},
	} {
		t.Run("present と residue は、"+name+"を aws の失敗として返し、確かめの行を1つも出さない", func(t *testing.T) {
			t.Parallel()

			for mode, step := range map[string]func(*job) error{"present": (*job).present, "residue": (*job).residue} {
				r := spreadDestroyed(t)
				if mode == "present" {
					r = spreadApplied(t)
				}

				r[c.key] = c.result

				out, err, _ := runSpread(t, spreadHarness(t, r).spreadProven(t), mode, step)

				var ae *replica.AWSError
				require.ErrorAs(t, err, &ae, mode)
				assert.Equal(t, c.call, ae.Call, mode)
				assert.NotContains(t, out, "✅", mode)
				assert.NotContains(t, out, "❌", mode)
			}
		})
	}

	for name, c := range map[string]struct {
		key    string
		result replicatest.Result
	}{
		"us-east-1 の、group の中の schedule の続きの頁": {schedulesKeyIn("default", east), replicatest.Result{Out: `{"Schedules":[],"NextToken":"t"}`}},
		"us-east-1 の鍵の一覧が空":                    {keysKeyIn(east), listKeys(t)},
		"us-west-2 の chat の構成の応答に欄が無い":         {chatKey, replicatest.Result{Out: `{}`}},
		"us-east-1 の購読の応答に同じ SubscriptionArn":  {subscriptionsKeyIn(east), replicatest.Result{Out: `{"Subscriptions":[{"SubscriptionArn":"arn:x","TopicArn":"` + topicARN(east, "tabp-x") + `"},{"SubscriptionArn":"arn:x","TopicArn":"` + topicARN(east, "tabp-x") + `"}]}`}},
	} {
		t.Run("present と residue は、"+name+"を読めない応答として返し、確かめの行を1つも出さない", func(t *testing.T) {
			t.Parallel()

			for mode, step := range map[string]func(*job) error{"present": (*job).present, "residue": (*job).residue} {
				r := spreadDestroyed(t)
				if mode == "present" {
					r = spreadApplied(t)
				}

				r[c.key] = c.result

				out, err, _ := runSpread(t, spreadHarness(t, r).spreadProven(t), mode, step)
				require.ErrorIs(t, err, replica.ErrResponse, mode)
				assert.NotContains(t, out, "✅", mode)
				assert.NotContains(t, out, "❌", mode)
			}
		})
	}
}

// ID で見分ける種類は run の region にだけ在る。ほかの置き場の確かめの後に出す ID の行に、その置き場の region を持ち越さない。
func Test_job_placesWithIDKinds(t *testing.T) {
	t.Parallel()

	const eastNotify = netRun + "-sandbox-notify-east"

	raw := strings.Replace(networkJSON, `{"name":"sandbox-notify","output":"notify_topic_name"}`,
		`{"name":"sandbox-notify","output":"notify_topic_name"},{"name":"sandbox-notify-east","output":"east_topic_name","region":"us-east-1"}`, 1)
	require.NotEqual(t, networkJSON, raw)

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(raw), nil }, "decl.json")
	require.NoError(t, err)

	rec := netRecord()
	rec.Resources[topicKind] = []string{netTopic, eastNotify}
	rec.Outputs["east_topic_name"] = eastNotify

	run := func(t *testing.T, mode string, r map[string]replicatest.Result, step func(*job) error) (string, *harness) {
		t.Helper()

		h := netHarness(t, r).proven(t)
		h.fs.Files[netRecordPath] = []byte(toJSON(t, rec))
		h.fs.Files[provenPath] = fingerprintOf(d, region)

		var out bytes.Buffer

		o := awsOpts(mode)
		o.run = netRun
		j := newJob(o, d, h.d, &out)

		require.NoError(t, step(j))
		require.NoError(t, j.r.Result(), out.String())
		assertNetPublic(t, out.String())

		return out.String(), h
	}

	scoped := func(t *testing.T, out string) {
		t.Helper()

		n := 0

		for line := range strings.SplitSeq(out, "\n") {
			if !strings.Contains(line, "region=") {
				continue
			}

			n++

			assert.NotRegexp(t, `resource=(vpc|subnet|route-table|security-group|vpc-endpoint)`, line)
		}

		assert.Positive(t, n, "us-east-1 の置き場の行が在る")
		assert.Contains(t, out, "resource=vpc; count=")
	}

	ec2Regions := func(t *testing.T, h *harness) {
		t.Helper()

		n := 0

		for _, args := range h.aws.CallArgs {
			if args[0] == "ec2" {
				n++

				assert.Equal(t, region, args[slices.Index(args, "--region")+1], strings.Join(args, " "))
			}
		}

		assert.Positive(t, n)
	}

	t.Run("present", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[topicsKeyIn(east)] = topicsIn(t, east, eastNotify)

		out, h := run(t, "present", r, (*job).present)
		scoped(t, out)
		ec2Regions(t, h)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=1\n")
	})

	t.Run("residue", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[topicsKeyIn(east)] = topicsIn(t, east, "tabp-x")

		out, h := run(t, "residue", r, (*job).residue)
		scoped(t, out)
		ec2Regions(t, h)
	})
}

func Test_classify_subscriptions(t *testing.T) {
	t.Parallel()

	d := eastOnlyDecl(t)
	set, kept := classify(d, inventory{topics: []string{eastTopic}, children: map[string][]child{subscriptionKind: parentsOf(eastTopic, eastTopic)}}, nil, east, now)

	assert.Equal(t, map[string]int{"sns-topic": 1, "sns-subscription": 2}, set.Undeletable)
	assert.Equal(t, []held{
		{Resource: "sns-topic", ID: eastTopic, Reason: heldNoDelete},
		{Resource: "sns-subscription", ID: eastTopic, Reason: heldNoDelete}, {Resource: "sns-subscription", ID: eastTopic, Reason: heldNoDelete},
	}, kept)
	assert.Empty(t, set.Deletable)
}

func Test_job_fingerprint(t *testing.T) {
	t.Parallel()

	of := func(d declaration, runRegion string) string {
		return (&job{decl: d, o: options{region: runRegion}}).fingerprint()
	}

	t.Run("同じ宣言と run の region は、読み直しても同じ 64 桁の16進", func(t *testing.T) {
		t.Parallel()

		assert.Regexp(t, `^[0-9a-f]{64}$`, of(spreadDecl(t), region))
		assert.Equal(t, of(spreadDecl(t), region), of(spreadDecl(t), region))
		assert.Equal(t, of(testDecl(t), region), of(testDecl(t), region))
	})

	t.Run("run の region・要素の region・名前・数・消し方・期待残存のどれが違っても変わる", func(t *testing.T) {
		t.Parallel()

		base := of(spreadDecl(t), region)

		for name, change := range map[string]func(d *declaration){
			"要素の region": func(d *declaration) {
				kd := d.Kinds[topicKind]
				kd.Names = slices.Clone(kd.Names)
				kd.Names[1].Region = ""
				d.Kinds[topicKind] = kd
			},
			"鍵の region": func(d *declaration) {
				kd := d.Kinds[keyKind]
				kd.Keys = slices.Clone(kd.Keys)
				kd.Keys[1].Region = ""
				d.Kinds[keyKind] = kd
			},
			"名前": func(d *declaration) {
				kd := d.Kinds["iam-policy"]
				kd.Names = []replica.Name{{Name: "sandbox-x", Output: "chat_policy_name"}}
				d.Kinds["iam-policy"] = kd
			},
			"親の1つあたりの数": func(d *declaration) {
				kd := d.Kinds[subscriptionKind]
				kd.Count = 2
				d.Kinds[subscriptionKind] = kd
			},
			"種類の欠け": func(d *declaration) { delete(d.Kinds, "chatbot-slack-channel") },
			"期待残存の窓": func(d *declaration) {
				d.Residue = []replica.Residue{{Kind: keyKind, State: "PendingDeletion", DeletionAfterDays: 7, ToleranceHours: 24}}
			},
			"接頭辞": func(d *declaration) { d.NamePrefix = "itxx" },
		} {
			d := spreadDecl(t)
			change(&d)

			assert.NotEqual(t, base, of(d, region), name)
		}

		assert.NotEqual(t, base, of(spreadDecl(t), east), "run の region")
	})
}

func Test_listers_secondRound(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)
	kind := func(name string) replica.Kind {
		k, ok := replica.LookupKind(name)
		require.True(t, ok)

		return k
	}

	t.Run("schedule は、`-` で始まる名前の group も、flag と1つの引数にして渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			groupsKeyIn(east):               names(t, "ScheduleGroups", "Name", "--debug"),
			schedulesKeyIn("--debug", east): names(t, "Schedules", "Name", "tabp-x"),
		})

		_, err := listers["scheduler-schedule"](f.Run, d, kind("scheduler-schedule"), east, &inventory{})
		require.NoError(t, err)
		require.Len(t, f.CallArgs, 2)
		assert.Equal(t, []string{"scheduler", "list-schedules", "--group-name=--debug", "--region", east, "--output", "json"}, f.CallArgs[1])
	})

	t.Run("大文字小文字だけが違う key の tag を持つ、接頭辞の外の資源が在っても、列挙を止めない", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam list-policies": {
			Out: `{"Policies":[{"PolicyName":"tabp-x","Tags":{"Owner":"a","owner":"b"}},{"PolicyName":"` + sp + `chat-read"}]}`,
		}})

		got, err := listers["iam-policy"](f.Run, d, kind("iam-policy"), region, &inventory{})
		require.NoError(t, err)
		assert.Equal(t, []string{sp + "chat-read"}, got)
	})

	t.Run("要素の中で同じ key が2回在る応答は、後の値の名前で読まずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam list-policies": {
			Out: `{"Policies":[{"PolicyName":"` + sp + `chat-read","PolicyName":"tabp-x"}]}`,
		}})

		_, err := listers["iam-policy"](f.Run, d, kind("iam-policy"), region, &inventory{})
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_job_present_secondRound(t *testing.T) {
	t.Parallel()

	t.Run("宣言の group が空で、同じ名前の schedule が別の group に在れば、正の対照は NG", func(t *testing.T) {
		t.Parallel()

		r := spreadApplied(t)
		r[schedulesKeyIn(eastGroup, east)] = names(t, "Schedules", "Name")
		r[schedulesKeyIn("default", east)] = names(t, "Schedules", "Name", eastGroup)

		out, err, res := runSpread(t, spreadHarness(t, r).withRecord(t, spreadRecord()), "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=scheduler-schedule; region=us-east-1; count=0\n")
		assert.Contains(t, out, "❌ 記録した資源が、この run の資源として見えない\n診断: kind=residue; resource=scheduler-schedule; region=us-east-1; count=1\n")
	})

	t.Run("最初の aws の呼び出しの時点で、指紋が書かれ、正の対照の結果は 2 に置き直されている", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadApplied(t)).spreadProven(t)
		h.fs.Files[provenPath] = []byte("前の起動の指紋\n")
		presentResult := filepath.Join(work, replica.ResultsDir, replica.StepPresent)

		calls := 0
		aws := h.d.aws
		h.d.aws = func(args ...string) ([]byte, error) {
			if calls++; calls == 1 {
				proven, _ := h.d.readFile(provenPath)
				result, _ := h.d.readFile(presentResult)

				assert.Equal(t, string(fingerprintOf(spreadDecl(t), region)), string(proven))
				assert.Equal(t, "2\n", string(result))
			}

			return aws(args...)
		}

		_, err, res := runSpread(t, h, "present", (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Positive(t, calls)
	})

	t.Run("前の指紋を消せなければ、何も起動せずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := spreadHarness(t, spreadApplied(t)).spreadProven(t)
		// 結果の置き直しは通し、その後の、前の file を消す所だけを失敗させる。
		remove := h.d.remove
		h.d.remove = func(path string) error {
			if path == provenPath {
				return os.ErrPermission
			}

			return remove(path)
		}

		out, err, _ := runSpread(t, h, "present", (*job).present)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
		assert.Empty(t, out)
	})

	t.Run("指紋は、消し方だけが違う宣言でも変わる", func(t *testing.T) {
		t.Parallel()

		kept := testDecl(t)
		kd := kept.Kinds["iam-role"]
		kd.Delete = replica.DeleteNone
		kept.Kinds["iam-role"] = kd

		assert.NotEqual(t, fingerprintOf(testDecl(t), region), fingerprintOf(kept, region))
	})
}

func Test_job_leftoversReport_exit(t *testing.T) {
	t.Parallel()

	h, dir := reportHarness(t, map[string]replicatest.Result{
		topicsKeyIn(east): topicsIn(t, east, eastTopic), subscriptionsKeyIn(east): subscriptionsIn(t, east, eastTopic),
	})
	h.d.readFile = func(path string) ([]byte, error) {
		if path == "decl.json" {
			return []byte(eastOnlyJSON), nil
		}

		return os.ReadFile(path)
	}

	var out bytes.Buffer

	args := []string{"leftovers-report", "-decl", "decl.json", "-region", east, "-out", dir, "-resident", residentName}
	assert.Equal(t, 1, execute(args, &out, h.d), out.String())
	assert.Contains(t, out.String(), "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=sns-subscription; count=1\n")
}
