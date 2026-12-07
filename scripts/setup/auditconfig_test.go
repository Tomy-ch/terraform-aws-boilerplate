package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 配信元は、admin（管理アカウント、auditAdmin）と log-archive（auditLA）の2つで組む。宣言に無いアカウントには
// stagingProdAccount を使う。
const (
	auditConfigBase   = "AWSLogs/" + auditAdmin + "/Config/"
	auditLABase       = "AWSLogs/" + auditLA + "/Config/"
	listLandingBase   = "s3api list-objects-v2 --bucket " + auditLanding + " --prefix "
	listConfigRegions = listLandingBase + auditConfigBase + " --no-paginate --delimiter /"
	listConfigObjects = listLandingBase + auditConfigBase + testRegion + "/ --no-paginate"
	listLARegions     = listLandingBase + auditLABase + " --no-paginate --delimiter /"
	listLAObjects     = listLandingBase + auditLABase + testRegion + "/ --no-paginate"
	auditLAKey        = auditLABase + testRegion + "/2026/12/4/ConfigSnapshot/y.json.gz"
	getLAReplicaRet   = "s3api get-object-retention --bucket " + auditBucket + " --key " + auditLAKey
	landingARN        = "arn:aws:s3:::" + auditLanding
	noSuchKey         = "An error occurred (NoSuchKey) when calling the GetObjectRetention operation: The specified key does not exist."
	noObjectLock      = "An error occurred (NoSuchObjectLockConfiguration) when calling the GetObjectRetention operation"
	malformedLine     = "  配信の文の形でない、object の書き込みを許す文か配信の Sid の文（Sid・Effect・principal・Action・Resource・aws:SourceAccount のどれかが違う）: "
)

// listObjects と listSegments は、受けの Bucket の prefix の下の、区切らない一覧と「/」で区切る一覧の呼び出し。
func listObjects(prefix string) string  { return listLandingBase + prefix + " --no-paginate" }
func listSegments(prefix string) string { return listObjects(prefix) + " --delimiter /" }

// deliveryOf は、アカウント id の Config の配信の文（usecases/audit-evidence の internal/config-landing/policy.tf の形）。
func deliveryOf(id string) map[string]any {
	return map[string]any{
		"Sid":       "AWSConfigBucketDelivery" + id,
		"Effect":    "Allow",
		"Principal": map[string]any{"Service": "config.amazonaws.com"},
		"Action":    "s3:PutObject",
		"Resource":  landingARN + "/AWSLogs/" + id + "/Config/*",
		"Condition": map[string]any{"StringEquals": map[string]any{"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceAccount": id}},
	}
}

// changed は、文 st の key を v に替えた写し。
func changed(st map[string]any, key string, v any) map[string]any {
	out := map[string]any{}
	for k, old := range st {
		out[k] = old
	}

	out[key] = v

	return out
}

// landingPolicyOf は、配信元ごとでない文に deliveries を続けた、受けの Bucket の Bucket Policy の応答。
func landingPolicyOf(t *testing.T, deliveries ...map[string]any) awsResult {
	t.Helper()

	statements := []map[string]any{
		{"Sid": "LandDeny", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": landingARN},
		{"Sid": "ConfigCheck", "Effect": "Allow", "Principal": map[string]any{"Service": "config.amazonaws.com"}, "Action": "s3:GetBucketAcl", "Resource": landingARN},
	}

	return policyOf(t, auditJSON(t, map[string]any{"Version": "2012-10-17", "Statement": append(statements, deliveries...)}))
}

// pageOf は、list-objects-v2 の1頁。keys は Contents、segments は CommonPrefixes、next は継続の token。
func pageOf(t *testing.T, next string, segments []string, keys ...[2]string) awsResult {
	t.Helper()

	page := map[string]any{"IsTruncated": next != ""}
	if next != "" {
		page["NextContinuationToken"] = next
	}

	contents := []map[string]string{}
	for _, k := range keys {
		contents = append(contents, map[string]string{"Key": k[0], "LastModified": k[1]})
	}

	prefixes := []map[string]string{}
	for _, s := range segments {
		prefixes = append(prefixes, map[string]string{"Prefix": s})
	}

	if len(contents) > 0 {
		page["Contents"] = contents
	}

	if len(prefixes) > 0 {
		page["CommonPrefixes"] = prefixes
	}

	page["KeyCount"] = len(contents) + len(prefixes)

	return ok(auditJSON(t, page))
}

// regionsOf は、base の直下に、Config が書き込みの確かめに置くファイルと、regions の段を持つ一覧。
func regionsOf(base string, regions ...string) awsResult {
	prefixes := make([]string, len(regions))
	for i, r := range regions {
		prefixes[i] = `{"Prefix":"` + base + r + `/"}`
	}

	return ok(`{"IsTruncated":false,"KeyCount":` + strconv.Itoa(1+len(regions)) + `,"Contents":[{"Key":"` + base +
		`ConfigWritabilityCheckFile","LastModified":"` + replicaCreated + `"}],"CommonPrefixes":[` + strings.Join(prefixes, ",") + `]}`)
}

// noObjects は、何も無い接頭辞の list-objects-v2 の応答。
const noObjects = `{"KeyCount":0,"IsTruncated":false}`

func utc(t *testing.T, s string) time.Time {
	t.Helper()

	at, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)

	return at
}

// assertNoAuditIdentifiers は、出力か失敗の文に、アカウントの ID・ARN・Bucket の名前・key・組織の ID が現れないこと。
func assertNoAuditIdentifiers(t *testing.T, text string) {
	t.Helper()

	assert.NotRegexp(t, `[0-9]{12}`, text)

	for _, mark := range []string{"arn:", "tabp-log-archive-audit", "organization-baseline", "AWSConfigBucketDelivery", "AWSLogs/<account>", "Config/", ".json.gz", "ConfigHistory", "ConfigSnapshot", auditOrgID, "token-mark", "role-mark", "session-mark"} {
		assert.NotContains(t, text, mark)
	}
}

func Test_parseAuditSince(t *testing.T) {
	t.Parallel()

	t.Run("空なら nil を返す", func(t *testing.T) {
		t.Parallel()

		got, err := parseAuditSince("")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	for name, in := range map[string]string{"Z の時刻": "2026-12-07T15:00:00Z", "+00:00 の時刻": "2026-12-07T15:00:00+00:00"} {
		t.Run(name+"を読む", func(t *testing.T) {
			t.Parallel()

			got, err := parseAuditSince(in)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.True(t, got.Equal(time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)))
		})
	}

	for name, in := range map[string]string{
		"UTC でない時刻":  "2026-12-07T15:00:00+09:00",
		"日付だけ":       "2026-12-07",
		"T の無い時刻":    "2026-12-07 15:00:00Z",
		"offset の無い": "2026-12-07T15:00:00",
		"時刻でない文字列":   "yesterday",
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseAuditSince(in)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_resolveConfigSources(t *testing.T) {
	t.Parallel()

	ids := map[string]string{"admin": auditAdmin, "log-archive": auditLA, "twin": auditLA}

	t.Run("宣言の順で、env をアカウントの ID へ解く", func(t *testing.T) {
		t.Parallel()

		got, err := resolveConfigSources([]string{"log-archive", "admin"}, ids)
		require.NoError(t, err)
		assert.Equal(t, []configSource{{"log-archive", auditLA}, {"admin", auditAdmin}}, got)
	})

	t.Run("宣言が空なら空を返す", func(t *testing.T) {
		t.Parallel()

		got, err := resolveConfigSources(nil, ids)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	fails := map[string]struct {
		envs []string
		want string
	}{
		"対応表に無い env":         {[]string{"admin", "dev"}, "宣言の配信元 dev が、アカウントの ID の対応表にありません"},
		"同じアカウントに解ける2つの env": {[]string{"log-archive", "twin"}, "宣言の配信元 twin が、ほかの配信元と同じアカウントに解けます"},
	}

	for name, c := range fails {
		t.Run(name+"なら errAWSResponse で、ID を文に載せない", func(t *testing.T) {
			t.Parallel()

			_, err := resolveConfigSources(c.envs, ids)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), c.want)
			assert.NotRegexp(t, `[0-9]{12}`, err.Error())
		})
	}
}

func Test_policyStrings(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		raw  string
		want []string
		ok   bool
	}{
		"文字列":        {`"a"`, []string{"a"}, true},
		"文字列の配列":     {`["a","b"]`, []string{"a", "b"}, true},
		"空の配列":       {`[]`, []string{}, true},
		"数":          {`1`, nil, false},
		"object":     {`{"a":"b"}`, nil, false},
		"数を含む配列":     {`["a",1]`, nil, false},
		"null":       {`null`, nil, false},
		"null を含む配列": {`["a",null]`, nil, false},
		"値が無い":       {``, nil, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := policyStrings(json.RawMessage(c.raw))
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.ok, ok)
		})
	}
}

func Test_deliveryStatement_delivers(t *testing.T) {
	t.Parallel()

	delivers := func(t *testing.T, st map[string]any) bool {
		t.Helper()

		var s deliveryStatement
		require.NoError(t, json.Unmarshal([]byte(auditJSON(t, st)), &s))

		return s.delivers()
	}

	plain := func(effect string, action any) map[string]any {
		return map[string]any{"Sid": "Other", "Effect": effect, "Principal": "*", "Action": action, "Resource": landingARN + "/*"}
	}

	counted := map[string]map[string]any{
		"配信の Sid の文":                 deliveryOf(auditAdmin),
		"配信の Sid で Effect が Deny の文": changed(deliveryOf(auditAdmin), "Effect", "Deny"),
		"配信の Sid で Action が読み取りの文":   changed(deliveryOf(auditAdmin), "Action", "s3:GetObject"),
		"別の Sid で s3:PutObject を許す文": plain("Allow", "s3:PutObject"),
		"別の Sid で s3:* を許す文":         plain("Allow", "s3:*"),
		"別の Sid で * を許す文":            plain("Allow", "*"),
		"別の Sid で s3:Put* を許す文":      plain("Allow", "s3:Put*"),
		"別の Sid で s3:Put?????? を許す文": plain("Allow", "s3:Put??????"),
		"Action の大文字と小文字が違う文":        plain("Allow", "S3:putobject"),
		"Action の配列に書き込みを含む文":        plain("Allow", []string{"s3:GetObject", "s3:PutObject"}),
		"Action を読めない Allow の文":      plain("Allow", 1),
		"Action が null の Allow の文":   plain("Allow", nil),
		"Action が null を含む Allow の文": plain("Allow", []any{"s3:GetObject", nil}),
		"Action が無い Allow の文":        {"Sid": "Other", "Effect": "Allow", "NotAction": "s3:GetObject"},
		"Action の型が壊れた Allow の文":     plain("Allow", "s3:[PutObject"),
	}

	for name, st := range counted {
		t.Run(name+"は数える", func(t *testing.T) {
			t.Parallel()
			assert.True(t, delivers(t, st))
		})
	}

	skipped := map[string]map[string]any{
		"書き込みを拒む文":               plain("Deny", "s3:PutObject"),
		"すべてを拒む文":                plain("Deny", "s3:*"),
		"読み取りだけを許す文":             plain("Allow", []string{"s3:GetBucketAcl", "s3:ListBucket"}),
		"s3:PutObjectAcl だけを許す文": plain("Allow", "s3:PutObjectAcl"),
		"ほかの service の書き込みを許す文":  plain("Allow", "sqs:SendMessage"),
		"Action が空の配列の Allow の文": plain("Allow", []string{}),
		"Effect が無く Sid も配信でない文": {"Sid": "Other", "Action": "s3:PutObject"},
	}

	for name, st := range skipped {
		t.Run(name+"は数えない", func(t *testing.T) {
			t.Parallel()
			assert.False(t, delivers(t, st))
		})
	}
}

func Test_oneString(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		raw  string
		want string
		ok   bool
	}{
		"文字列":        {`"a"`, "a", true},
		"文字列1つの配列":   {`["a"]`, "a", true},
		"null":       {`null`, "", false},
		"null を含む配列": {`[null]`, "", false},
		"文字列2つの配列":   {`["a","b"]`, "", false},
		"空の配列":       {`[]`, "", false},
		"数":          {`1`, "", false},
		"object":     {`{"a":"b"}`, "", false},
		"数の配列":       {`[1]`, "", false},
		"値が無い":       {``, "", false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := oneString(json.RawMessage(c.raw))
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.ok, ok)
		})
	}
}

func Test_deliveryStatement_account(t *testing.T) {
	t.Parallel()

	account := func(t *testing.T, st map[string]any) (string, bool) {
		t.Helper()

		var s deliveryStatement
		require.NoError(t, json.Unmarshal([]byte(auditJSON(t, st)), &s))

		return s.account(landingARN)
	}

	sourceAccount := func(v any) map[string]any {
		return map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": v}}
	}

	goods := map[string]map[string]any{
		"宣言の形の文":                      deliveryOf(auditAdmin),
		"Action が文字列1つの配列":            changed(deliveryOf(auditAdmin), "Action", []string{"s3:PutObject"}),
		"Resource が文字列1つの配列":          changed(deliveryOf(auditAdmin), "Resource", []string{landingARN + "/" + auditConfigBase + "*"}),
		"service が文字列1つの配列":           changed(deliveryOf(auditAdmin), "Principal", map[string]any{"Service": []string{"config.amazonaws.com"}}),
		"aws:SourceAccount が文字列1つの配列": changed(deliveryOf(auditAdmin), "Condition", sourceAccount([]string{auditAdmin})),
		"条件の key の大文字と小文字が違う":         changed(deliveryOf(auditAdmin), "Condition", map[string]any{"StringEquals": map[string]any{"AWS:sourceaccount": auditAdmin}}),
	}

	for name, st := range goods {
		t.Run(name+"なら、そのアカウントの ID を返す", func(t *testing.T) {
			t.Parallel()

			id, ok := account(t, st)
			assert.True(t, ok)
			assert.Equal(t, auditAdmin, id)
		})
	}

	bads := map[string]map[string]any{
		"Action が s3:GetObject": changed(deliveryOf(auditAdmin), "Action", "s3:GetObject"),
		"Action が s3:*":         changed(deliveryOf(auditAdmin), "Action", "s3:*"),
		"Action が2つ":            changed(deliveryOf(auditAdmin), "Action", []string{"s3:PutObject", "s3:PutObjectAcl"}),
		"Action が無い":            changed(deliveryOf(auditAdmin), "Action", nil),
		"Sid の末尾が12桁でない":        changed(deliveryOf(auditAdmin), "Sid", "AWSConfigBucketDelivery1111"),
		"Sid の末尾が無い":            changed(deliveryOf(auditAdmin), "Sid", "AWSConfigBucketDelivery"),
		"Sid がアカウントの ID だけ":     changed(deliveryOf(auditAdmin), "Sid", auditAdmin),
		"Sid が無い":               changed(deliveryOf(auditAdmin), "Sid", nil),
		"aws:SourceAccount が StringEquals と StringNotEquals の両方に在る": changed(deliveryOf(auditAdmin), "Condition", map[string]any{
			"StringEquals": map[string]any{"aws:SourceAccount": auditAdmin}, "StringNotEquals": map[string]any{"aws:SourceAccount": auditAdmin},
		}),
		"aws:SourceAccount が StringEquals と ForAnyValue:StringEquals の両方に在る": changed(deliveryOf(auditAdmin), "Condition", map[string]any{
			"StringEquals": map[string]any{"aws:SourceAccount": auditAdmin}, "ForAnyValue:StringEquals": map[string]any{"aws:SourceAccount": auditLA},
		}),
		"Effect が Deny":               changed(deliveryOf(auditAdmin), "Effect", "Deny"),
		"principal が *":               changed(deliveryOf(auditAdmin), "Principal", "*"),
		"principal が AWS のアカウント":      changed(deliveryOf(auditAdmin), "Principal", map[string]any{"AWS": auditAdmin}),
		"principal が service とほかの主体":  changed(deliveryOf(auditAdmin), "Principal", map[string]any{"Service": "config.amazonaws.com", "AWS": "*"}),
		"principal がほかの service":      changed(deliveryOf(auditAdmin), "Principal", map[string]any{"Service": "cloudtrail.amazonaws.com"}),
		"principal が service 2つ":      changed(deliveryOf(auditAdmin), "Principal", map[string]any{"Service": []string{"config.amazonaws.com", "x.amazonaws.com"}}),
		"principal が無い":               changed(deliveryOf(auditAdmin), "Principal", nil),
		"Resource がほかのアカウントの接頭辞":      changed(deliveryOf(auditAdmin), "Resource", landingARN+"/"+auditLABase+"*"),
		"Resource がほかの Bucket":        changed(deliveryOf(auditAdmin), "Resource", "arn:aws:s3:::"+auditBucket+"/"+auditConfigBase+"*"),
		"Resource が Bucket の全体":       changed(deliveryOf(auditAdmin), "Resource", landingARN+"/*"),
		"Resource が2つ":                changed(deliveryOf(auditAdmin), "Resource", []string{landingARN + "/" + auditConfigBase + "*", landingARN + "/*"}),
		"aws:SourceAccount がほかのアカウント": changed(deliveryOf(auditAdmin), "Condition", sourceAccount(auditLA)),
		"aws:SourceAccount が2つ":       changed(deliveryOf(auditAdmin), "Condition", sourceAccount([]string{auditAdmin, auditLA})),
		"aws:SourceAccount が無い":       changed(deliveryOf(auditAdmin), "Condition", map[string]any{"StringEquals": map[string]any{"s3:x-amz-acl": "bucket-owner-full-control"}}),
		"条件が無い":                       changed(deliveryOf(auditAdmin), "Condition", nil),
		"条件の演算子が StringLike":          changed(deliveryOf(auditAdmin), "Condition", map[string]any{"StringLike": map[string]any{"aws:SourceAccount": auditAdmin}}),
		"aws:SourceAccount が大文字と小文字の違う key で2つ": changed(deliveryOf(auditAdmin), "Condition",
			map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": auditAdmin, "AWS:SourceAccount": auditAdmin}}),
	}

	for name, st := range bads {
		t.Run(name+"なら配信の文としない", func(t *testing.T) {
			t.Parallel()

			_, ok := account(t, st)
			assert.False(t, ok)
		})
	}
}

func Test_checkConfigSourcePolicy(t *testing.T) {
	t.Parallel()

	both := []configSource{{"admin", auditAdmin}, {"log-archive", auditLA}}

	run := func(t *testing.T, policy awsResult, sources []configSource) (string, bool, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		matched, err := checkConfigSourcePolicy(testClient(newFakeAWS(t, map[string]awsResult{getLandingPolicy: policy})), rep, &out, auditTestNames(), sources)

		return out.String(), matched, err, rep.result()
	}

	line := func(declared, statements int) string {
		return "宣言の配信元と、受けの Bucket の Bucket Policy の配信の文の配信元（Sid・Resource・aws:SourceAccount）が一致する（宣言 " +
			strconv.Itoa(declared) + "、Bucket Policy " + strconv.Itoa(statements) + "）"
	}

	t.Run("配信の文の集合が宣言と一致すれば通し、ID も ARN も出さない", func(t *testing.T) {
		t.Parallel()

		out, matched, err, res := run(t, landingPolicyOf(t, deliveryOf(auditLA), deliveryOf(auditAdmin)), both)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.True(t, matched)
		assert.Equal(t, "# t\n✅ "+line(2, 2)+"\n", out)
	})

	ngs := map[string]struct {
		policy  func(t *testing.T) awsResult
		line    string
		details []string
	}{
		"配信の文が1つ少ない": {
			func(t *testing.T) awsResult { return landingPolicyOf(t, deliveryOf(auditAdmin)) },
			line(2, 1), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n"},
		},
		"配信の文が1つも無い": {
			func(t *testing.T) awsResult { return landingPolicyOf(t) },
			line(2, 0), []string{"  Bucket Policy に配信の文が無い配信元: admin・log-archive\n"},
		},
		"配信の文が1つ多い": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA), deliveryOf(stagingProdAccount))
			},
			line(2, 3), []string{"  宣言に無いアカウントの配信の文: 1 件\n"},
		},
		"数は同じで、アカウントが1つ違う": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(stagingProdAccount))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n", "  宣言に無いアカウントの配信の文: 1 件\n"},
		},
		"同じアカウントの配信の文が2つ在り、数は宣言と同じ": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditAdmin))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n"},
		},
		"同じアカウントの配信の文が2つ在り、集合は宣言と同じ": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA), deliveryOf(auditLA))
			},
			line(2, 3), nil,
		},
		"Sid は合うが、aws:SourceAccount がほかのアカウント": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin),
					changed(deliveryOf(auditLA), "Condition", map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": auditAdmin}}))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n", malformedLine + "1 件\n"},
		},
		"Sid は合うが、Resource がほかのアカウントの接頭辞": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), changed(deliveryOf(auditLA), "Resource", landingARN+"/"+auditConfigBase+"*"))
			},
			line(2, 2), []string{malformedLine + "1 件\n"},
		},
		"宣言の文はそろうが、別の Sid で、宣言に無いアカウントの配信を許す文が在る": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA), changed(deliveryOf(stagingProdAccount), "Sid", "SandboxDelivery"))
			},
			line(2, 3), []string{malformedLine + "1 件\n"},
		},
		"宣言の文はそろうが、別の Sid で、だれにでも書き込みを許す文が在る": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA),
					map[string]any{"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": landingARN + "/*"})
			},
			line(2, 3), []string{malformedLine + "1 件\n"},
		},
		"配信の文の Sid が、アカウントの ID だけに替わっている": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), changed(deliveryOf(auditLA), "Sid", auditLA))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n", malformedLine + "1 件\n"},
		},
		"宣言の文はそろうが、Action が null の Allow の文が在る": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA), map[string]any{"Sid": "Other", "Effect": "Allow", "Action": nil})
			},
			line(2, 3), []string{malformedLine + "1 件\n"},
		},
		"配信の文の Action が読み取りに替わっている": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), changed(deliveryOf(auditLA), "Action", "s3:GetObject"))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n", malformedLine + "1 件\n"},
		},
		"aws:SourceAccount の片方が正しく、大文字と小文字の違う key のもう片方が複数のアカウント": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), changed(deliveryOf(auditLA), "Condition",
					map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": auditLA, "AWS:SourceAccount": []string{auditLA, stagingProdAccount}}}))
			},
			line(2, 2), []string{"  Bucket Policy に配信の文が無い配信元: log-archive\n", malformedLine + "1 件\n"},
		},
		"集合は合うが、配信の文の形でない文が余分に在る": {
			func(t *testing.T) awsResult {
				return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA), changed(deliveryOf(auditLA), "Effect", "Deny"))
			},
			line(2, 3), []string{malformedLine + "1 件\n"},
		},
	}

	for name, c := range ngs {
		t.Run(name+"なら NG にし、env の名前と件数だけを出す", func(t *testing.T) {
			t.Parallel()

			out, matched, err, res := run(t, c.policy(t), both)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.False(t, matched)
			assert.Contains(t, out, "❌ "+c.line+"\n")

			for _, d := range c.details {
				assert.Contains(t, out, d)
			}

			assertNoAuditIdentifiers(t, out)
		})
	}

	shapes := map[string]awsResult{
		"Policy が JSON でない":   ok(`{"Policy":"not json"}`),
		"Statement が空":        ok(`{"Policy":"{\"Statement\":[]}"}`),
		"Statement が無い":       ok(`{"Policy":"{}"}`),
		"Policy が無い":          ok(`{}`),
		"応答が null":            ok(`null`),
		"Statement が配列でない":    ok(`{"Policy":"{\"Statement\":{\"Sid\":\"x\"}}"}`),
		"Sid が文字列でない文が在る":     ok(`{"Policy":"{\"Statement\":[{\"Sid\":1}]}"}`),
		"Condition の形が違う文が在る": ok(`{"Policy":"{\"Statement\":[{\"Sid\":\"x\",\"Condition\":\"y\"}]}"}`),
	}

	for name, policy := range shapes {
		t.Run(name+"なら errAWSResponse で、行を出さない", func(t *testing.T) {
			t.Parallel()

			out, matched, err, _ := run(t, policy, both)
			require.ErrorIs(t, err, errAWSResponse)
			assert.False(t, matched)
			assert.Equal(t, "# t\n", out)
		})
	}

	t.Run("Bucket Policy の読み取りの失敗は確認に通さず、文に Bucket の名前も ID も載せない", func(t *testing.T) {
		t.Parallel()

		denied := fail(t, "An error occurred (AccessDenied) when calling the GetBucketPolicy operation: User: arn:aws:sts::"+auditLA+":assumed-role/role-mark/session-mark is not authorized on resource: "+landingARN)
		out, matched, err, _ := run(t, denied, both)
		require.ErrorIs(t, err, errAWSFailed)
		assert.False(t, matched)
		assert.Equal(t, "aws s3api get-bucket-policy: AccessDenied（GetBucketPolicy）: aws の呼び出しが失敗しました", err.Error())
		assert.Equal(t, "# t\n", out)
	})
}

func Test_listLanding(t *testing.T) {
	t.Parallel()

	const prefix = auditConfigBase + testRegion + "/"

	first := listObjects(prefix)
	second := first + " --continuation-token token-mark-1"
	third := first + " --continuation-token token-mark-2"
	key := func(n string) [2]string { return [2]string{prefix + n, replicaCreated} }

	collect := func(t *testing.T, responses map[string]awsResult, delimited bool, stopAt string) ([]string, *fakeAWS, error) {
		t.Helper()

		var seen []string

		f := newFakeAWS(t, responses)
		err := listLanding(testClient(f), auditLanding, prefix, delimited, func(page landingPage) (bool, error) {
			for _, o := range page.Contents {
				seen = append(seen, strings.TrimPrefix(o.Key, prefix))

				if strings.TrimPrefix(o.Key, prefix) == stopAt {
					return true, nil
				}
			}

			for _, p := range page.CommonPrefixes {
				seen = append(seen, strings.TrimPrefix(p.Prefix, prefix))
			}

			return false, nil
		})

		return seen, f, err
	}

	t.Run("1頁で終わる一覧を visit に渡す", func(t *testing.T) {
		t.Parallel()

		seen, f, err := collect(t, map[string]awsResult{first: pageOf(t, "", nil, key("a"), key("b"))}, false, "")
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, seen)
		assert.Equal(t, []string{first}, f.joined())
	})

	t.Run("継続の token を渡して、頁を最後までたどる", func(t *testing.T) {
		t.Parallel()

		seen, f, err := collect(t, map[string]awsResult{
			first:  pageOf(t, "token-mark-1", nil, key("a")),
			second: pageOf(t, "token-mark-2", nil, key("b")),
			third:  pageOf(t, "", nil, key("c")),
		}, false, "")
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b", "c"}, seen)
		assert.Equal(t, []string{first, second, third}, f.joined())
	})

	t.Run("visit が止めれば、次の頁を読まない", func(t *testing.T) {
		t.Parallel()

		seen, f, err := collect(t, map[string]awsResult{first: pageOf(t, "token-mark-1", nil, key("a"), key("b"))}, false, "a")
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, seen)
		assert.Equal(t, []string{first}, f.joined())
	})

	t.Run("区切れば --delimiter / を渡し、直下の段を受ける", func(t *testing.T) {
		t.Parallel()

		seen, f, err := collect(t, map[string]awsResult{listSegments(prefix): pageOf(t, "", []string{prefix + "2026/"}, key("file"))}, true, "")
		require.NoError(t, err)
		assert.Equal(t, []string{"file", "2026/"}, seen)
		assert.Equal(t, []string{listSegments(prefix)}, f.joined())
	})

	t.Run("何も無い一覧は、空の頁を1つ渡して終わる", func(t *testing.T) {
		t.Parallel()

		seen, _, err := collect(t, map[string]awsResult{first: ok(`{"RequestCharged":null,"KeyCount":0,"IsTruncated":false}`)}, false, "")
		require.NoError(t, err)
		assert.Empty(t, seen)
	})

	shapes := map[string]map[string]awsResult{
		"key が接頭辞の外":                             {first: pageOf(t, "", nil, [2]string{"other/" + prefix + "a", replicaCreated})},
		"段が接頭辞の外":                                {first: pageOf(t, "", []string{"other/2026/"})},
		"段が接頭辞そのもの":                              {first: pageOf(t, "", []string{prefix})},
		"段が / で終わらない":                            {first: pageOf(t, "", []string{prefix + "2026"})},
		"IsTruncated が true で token が無い":         {first: ok(`{"KeyCount":0,"IsTruncated":true}`)},
		"IsTruncated が false で token が在る":        {first: ok(`{"KeyCount":0,"IsTruncated":false,"NextContinuationToken":"token-mark-1"}`)},
		"空の object":                              {first: ok(`{}`)},
		"KeyCount が無い":                           {first: ok(`{"IsTruncated":false}`)},
		"IsTruncated が無い":                        {first: ok(`{"KeyCount":0}`)},
		"IsTruncated が無く token が在る":              {first: ok(`{"KeyCount":0,"NextContinuationToken":"token-mark-1"}`)},
		"KeyCount が 0 で key が1つ在る":               {first: ok(`{"KeyCount":0,"IsTruncated":false,"Contents":[{"Key":"` + prefix + `2026/12/4/ConfigHistory/x.json.gz","LastModified":"` + replicaCreated + `"}]}`)},
		"KeyCount が 0 で段が1つ在る":                   {first: ok(`{"KeyCount":0,"IsTruncated":false,"CommonPrefixes":[{"Prefix":"` + prefix + `2026/"}]}`)},
		"KeyCount が key と段の数の和より多い":              {first: ok(`{"KeyCount":2,"IsTruncated":false,"Contents":[{"Key":"` + prefix + `a","LastModified":"` + replicaCreated + `"}]}`)},
		"配信を持つ頁の IsTruncated が true で token が無い": {first: ok(`{"KeyCount":1,"IsTruncated":true,"Contents":[{"Key":"` + prefix + `2026/12/4/ConfigHistory/x.json.gz","LastModified":"` + replicaCreated + `"}]}`)},
		"継続の token が前の頁と同じ": {
			first:  pageOf(t, "token-mark-1", nil, key("a")),
			second: pageOf(t, "token-mark-1", nil, key("b")),
		},
		"継続の token が2つ前の頁と同じ": {
			first:  pageOf(t, "token-mark-1", nil, key("a")),
			second: pageOf(t, "token-mark-2", nil, key("b")),
			third:  pageOf(t, "token-mark-1", nil, key("c")),
		},
		"応答が null":        {first: ok(`null`)},
		"応答が JSON でない":    {first: ok(`not-json`)},
		"Contents が配列でない": {first: ok(`{"KeyCount":1,"IsTruncated":false,"Contents":{"Key":"x"}}`)},
	}

	for name, responses := range shapes {
		t.Run(name+"なら errAWSResponse で、文に key も token も載せない", func(t *testing.T) {
			t.Parallel()

			seen, _, err := collect(t, responses, false, "2026/12/4/ConfigHistory/x.json.gz")
			require.ErrorIs(t, err, errAWSResponse)
			assertNoAuditIdentifiers(t, err.Error())
			assert.NotContains(t, seen, "2026/12/4/ConfigHistory/x.json.gz", "読めない頁の中身を visit に渡さない")
		})
	}

	t.Run("次の頁の KeyCount が中身と合わなければ errAWSResponse で、その頁の中身を visit に渡さない", func(t *testing.T) {
		t.Parallel()

		seen, _, err := collect(t, map[string]awsResult{
			first:  pageOf(t, "token-mark-1", nil, key("a")),
			second: ok(`{"KeyCount":0,"IsTruncated":false,"Contents":[{"Key":"` + prefix + `b","LastModified":"` + replicaCreated + `"}]}`),
		}, false, "")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{"a"}, seen)
	})

	t.Run("visit の失敗をそのまま返し、次の頁を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{first: pageOf(t, "token-mark-1", nil, key("a"))})
		err := listLanding(testClient(f), auditLanding, prefix, false, func(landingPage) (bool, error) { return false, errDeclShape })
		require.ErrorIs(t, err, errDeclShape)
		assert.Equal(t, []string{first}, f.joined())
	})

	for name, call := range map[string]string{"最初の頁": first, "次の頁": second} {
		t.Run(name+"の aws の失敗は、code と操作の名前だけにする", func(t *testing.T) {
			t.Parallel()

			denied := fail(t, "An error occurred (AccessDenied) when calling the ListObjectsV2 operation: User: arn:aws:sts::"+auditLA+":assumed-role/role-mark/session-mark is not authorized on resource: "+landingARN+"/"+prefix)
			_, _, err := collect(t, map[string]awsResult{first: pageOf(t, "token-mark-1", nil, key("a")), call: denied}, false, "")
			require.ErrorIs(t, err, errAWSFailed)
			assert.Equal(t, "aws s3api list-objects-v2: AccessDenied（ListObjectsV2）: aws の呼び出しが失敗しました", err.Error())
		})
	}
}

func Test_landingSegments(t *testing.T) {
	t.Parallel()

	t.Run("頁をまたいで、直下の段の名前を返し、直下のファイルは数えない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			listConfigRegions: pageOf(t, "token-mark-1", []string{auditConfigBase + "ap-northeast-1/"}, [2]string{auditConfigBase + "ConfigWritabilityCheckFile", replicaCreated}),
			listConfigRegions + " --continuation-token token-mark-1": pageOf(t, "", []string{auditConfigBase + "us-east-1/"}),
		})
		got, err := landingSegments(testClient(f), auditLanding, auditConfigBase)
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, got)
	})

	t.Run("段が無ければ空を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listConfigRegions: regionsOf(auditConfigBase)})
		got, err := landingSegments(testClient(f), auditLanding, auditConfigBase)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("一覧の失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listConfigRegions: ok(`null`)})
		_, err := landingSegments(testClient(f), auditLanding, auditConfigBase)
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_numberedSegments(t *testing.T) {
	t.Parallel()

	const prefix = auditConfigBase + testRegion + "/2026/"

	run := func(t *testing.T, lo, hi int, keep func(int) bool, segments ...string) ([]string, []int, error) {
		t.Helper()

		full := make([]string, len(segments))
		for i, s := range segments {
			full[i] = prefix + s + "/"
		}

		f := newFakeAWS(t, map[string]awsResult{listSegments(prefix): pageOf(t, "", full)})

		return numberedSegments(testClient(f), auditLanding, prefix, lo, hi, keep)
	}

	all := func(int) bool { return true }

	t.Run("桁をそろえない段も、そろえた段も、数として読む", func(t *testing.T) {
		t.Parallel()

		prefixes, numbers, err := run(t, 1, 12, all, "1", "12", "02", "9")
		require.NoError(t, err)
		assert.Equal(t, []string{prefix + "1/", prefix + "12/", prefix + "02/", prefix + "9/"}, prefixes)
		assert.Equal(t, []int{1, 12, 2, 9}, numbers)
	})

	t.Run("keep が残した数の段だけを返す", func(t *testing.T) {
		t.Parallel()

		prefixes, numbers, err := run(t, 1, 12, func(n int) bool { return n >= 10 }, "2", "10", "9", "11")
		require.NoError(t, err)
		assert.Equal(t, []string{prefix + "10/", prefix + "11/"}, prefixes)
		assert.Equal(t, []int{10, 11}, numbers)
	})

	t.Run("段が無ければ空を返す", func(t *testing.T) {
		t.Parallel()

		prefixes, _, err := run(t, 1, 12, all)
		require.NoError(t, err)
		assert.Empty(t, prefixes)
	})

	t.Run("上限と下限の数は読む", func(t *testing.T) {
		t.Parallel()

		_, numbers, err := run(t, 1, 12, all, "1", "12")
		require.NoError(t, err)
		assert.Equal(t, []int{1, 12}, numbers)
	})

	for name, segment := range map[string]string{
		"数でない段":           "ConfigHistory",
		"上限の1つ上":          "13",
		"下限の1つ下":          "0",
		"符号の付いた数":         "+5",
		"負の数":             "-1",
		"数に字が続く段":         "5a",
		"空白を含む段":          " 5",
		"桁の多すぎる数":         "99999999999999999999",
		"小数":              "1.5",
		"keep が落とす、数でない段": "x",
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := run(t, 1, 12, func(int) bool { return false }, "3", segment)
			require.ErrorIs(t, err, errAWSResponse)
			assertNoAuditIdentifiers(t, err.Error())
		})
	}
	t.Run("一覧の失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listSegments(prefix): ok(`null`)})
		_, _, err := numberedSegments(testClient(f), auditLanding, prefix, 1, 12, all)
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_sinceDayPrefixes(t *testing.T) {
	t.Parallel()

	const region = auditConfigBase + testRegion + "/"

	segments := func(t *testing.T, prefix string, names ...string) awsResult {
		t.Helper()

		full := make([]string, len(names))
		for i, n := range names {
			full[i] = prefix + n + "/"
		}

		return pageOf(t, "", full)
	}

	t.Run("since の前日以後の日の段だけを返し、それより前の年と月の下は読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			listSegments(region):              segments(t, region, "2025", "2026", "2027"),
			listSegments(region + "2026/"):    segments(t, region+"2026/", "11", "12"),
			listSegments(region + "2026/12/"): segments(t, region+"2026/12/", "5", "6", "7", "31"),
			listSegments(region + "2027/"):    segments(t, region+"2027/", "1"),
			listSegments(region + "2027/1/"):  segments(t, region+"2027/1/", "1"),
		})
		got, err := sinceDayPrefixes(testClient(f), auditLanding, region, utc(t, "2026-12-07T15:00:00Z"))
		require.NoError(t, err)
		assert.Equal(t, []string{region + "2026/12/6/", region + "2026/12/7/", region + "2026/12/31/", region + "2027/1/1/"}, got)
		assert.Len(t, f.joined(), 5, "2025 と 2026/11 の下は読まない")
	})

	boundaries := map[string]struct {
		since string
		want  []string
	}{
		"月の初日なら、前の月の末日から":      {"2026-12-01T00:00:00Z", []string{region + "2026/11/30/", region + "2026/12/1/", region + "2026/12/30/", region + "2026/12/31/", region + "2027/1/1/"}},
		"年の初日なら、前の年の末日から":      {"2027-01-01T00:00:00Z", []string{region + "2026/12/31/", region + "2027/1/1/"}},
		"日の終わりの1秒前でも、同じ日の前日から": {"2026-12-01T23:59:59Z", []string{region + "2026/11/30/", region + "2026/12/1/", region + "2026/12/30/", region + "2026/12/31/", region + "2027/1/1/"}},
	}

	for name, c := range boundaries {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{
				listSegments(region):              segments(t, region, "2026", "2027"),
				listSegments(region + "2026/"):    segments(t, region+"2026/", "10", "11", "12"),
				listSegments(region + "2026/11/"): segments(t, region+"2026/11/", "29", "30"),
				listSegments(region + "2026/12/"): segments(t, region+"2026/12/", "1", "30", "31"),
				listSegments(region + "2027/"):    segments(t, region+"2027/", "1"),
				listSegments(region + "2027/1/"):  segments(t, region+"2027/1/", "1"),
			})
			got, err := sinceDayPrefixes(testClient(f), auditLanding, region, utc(t, c.since))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
			assert.NotContains(t, f.joined(), listSegments(region+"2026/10/"))
		})
	}

	t.Run("since より後の年が無ければ空を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listSegments(region): segments(t, region, "2024", "2025")})
		got, err := sinceDayPrefixes(testClient(f), auditLanding, region, utc(t, "2026-12-07T15:00:00Z"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	shapes := map[string]map[string]awsResult{
		"年の段が数でない":  {listSegments(region): segments(t, region, "ConfigHistory")},
		"年の段が0":     {listSegments(region): segments(t, region, "0")},
		"年の段が10000": {listSegments(region): segments(t, region, "10000")},
		"月の段が0": {
			listSegments(region):           segments(t, region, "2026"),
			listSegments(region + "2026/"): segments(t, region+"2026/", "0"),
		},
		"日の段が0": {
			listSegments(region):              segments(t, region, "2026"),
			listSegments(region + "2026/"):    segments(t, region+"2026/", "12"),
			listSegments(region + "2026/12/"): segments(t, region+"2026/12/", "0"),
		},
		"月の段が13": {
			listSegments(region):           segments(t, region, "2026"),
			listSegments(region + "2026/"): segments(t, region+"2026/", "13"),
		},
		"日の段が32": {
			listSegments(region):              segments(t, region, "2026"),
			listSegments(region + "2026/"):    segments(t, region+"2026/", "12"),
			listSegments(region + "2026/12/"): segments(t, region+"2026/12/", "32"),
		},
	}

	for name, responses := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := sinceDayPrefixes(testClient(newFakeAWS(t, responses)), auditLanding, region, utc(t, "2026-12-07T15:00:00Z"))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_firstDelivery(t *testing.T) {
	t.Parallel()

	const prefix = auditConfigBase + testRegion + "/"

	history := prefix + "2026/12/4/ConfigHistory/x.json.gz"
	snapshot := prefix + "2026/12/4/ConfigSnapshot/y.json.gz"
	other := prefix + "2026/12/4/OversizedChangeNotification/z.json.gz"

	run := func(t *testing.T, since *time.Time, responses map[string]awsResult) (landingObject, bool, *fakeAWS, error) {
		t.Helper()

		f := newFakeAWS(t, responses)
		obj, found, err := firstDelivery(testClient(f), auditLanding, prefix, since)

		return obj, found, f, err
	}

	t.Run("配信の段を持たない key を飛ばして、最初の ConfigHistory を返す", func(t *testing.T) {
		t.Parallel()

		obj, found, _, err := run(t, nil, map[string]awsResult{listObjects(prefix): pageOf(t, "", nil,
			[2]string{prefix + "ConfigWritabilityCheckFile", "not a time"}, [2]string{other, "not a time"},
			[2]string{history, replicaCreated}, [2]string{snapshot, auditCreated})})
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, history, obj.key)
		assert.True(t, obj.created.Equal(utc(t, "2026-12-04T01:00:00Z")))
	})

	t.Run("ConfigSnapshot の段の key も配信として返す", func(t *testing.T) {
		t.Parallel()

		obj, found, _, err := run(t, nil, map[string]awsResult{listObjects(prefix): pageOf(t, "", nil, [2]string{snapshot, replicaCreated})})
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, snapshot, obj.key)
	})

	t.Run("次の頁に在る配信を見つけ、その先の頁は読まない", func(t *testing.T) {
		t.Parallel()

		obj, found, f, err := run(t, nil, map[string]awsResult{
			listObjects(prefix): pageOf(t, "token-mark-1", nil, [2]string{other, replicaCreated}),
			listObjects(prefix) + " --continuation-token token-mark-1": pageOf(t, "token-mark-2", nil, [2]string{history, replicaCreated}),
		})
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, history, obj.key)
		assert.Len(t, f.joined(), 2)
	})

	nones := map[string]awsResult{
		"何も無い":                            ok(noObjects),
		"配信の段を持たない key だけ":                pageOf(t, "", nil, [2]string{prefix + "ConfigWritabilityCheckFile", replicaCreated}, [2]string{other, replicaCreated}),
		"段の名前で終わる key だけ":                 pageOf(t, "", nil, [2]string{prefix + "2026/12/4/ConfigHistory", replicaCreated}),
		"段の名前と / で終わる、空の object の key だけ": pageOf(t, "", nil, [2]string{prefix + "2026/12/4/ConfigHistory/", replicaCreated}, [2]string{prefix + "2026/12/4/ConfigSnapshot/", replicaCreated}),
		"日の段の下でない ConfigHistory の key だけ": pageOf(t, "", nil, [2]string{prefix + "ConfigHistory/x.json.gz", replicaCreated}, [2]string{prefix + "2026/12/ConfigHistory/x.json.gz", replicaCreated}),
		"配信の段の下にさらに段を持つ key だけ":           pageOf(t, "", nil, [2]string{prefix + "2026/12/4/ConfigHistory/sub/x.json.gz", replicaCreated}),
		"年・月・日の段が数でない key だけ":             pageOf(t, "", nil, [2]string{prefix + "y/m/d/ConfigHistory/x.json.gz", replicaCreated}),
	}

	for name, page := range nones {
		t.Run(name+"なら、無いと返す", func(t *testing.T) {
			t.Parallel()

			_, found, _, err := run(t, nil, map[string]awsResult{listObjects(prefix): page})
			require.NoError(t, err)
			assert.False(t, found)
		})
	}

	sinces := map[string]struct {
		modified string
		found    bool
	}{
		"LastModified が since ちょうど": {"2026-12-04T01:00:00+00:00", true},
		"LastModified が since の1秒前": {"2026-12-04T00:59:59+00:00", false},
		"LastModified が since の1秒後": {"2026-12-04T01:00:01+00:00", true},
	}

	for name, c := range sinces {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			since := utc(t, "2026-12-04T01:00:00Z")
			_, found, _, err := run(t, &since, map[string]awsResult{listObjects(prefix): pageOf(t, "", nil, [2]string{history, c.modified})})
			require.NoError(t, err)
			assert.Equal(t, c.found, found)
		})
	}

	t.Run("since より前の配信を飛ばして、以後の配信を返す", func(t *testing.T) {
		t.Parallel()

		since := utc(t, "2026-12-04T01:00:00Z")
		obj, found, _, err := run(t, &since, map[string]awsResult{listObjects(prefix): pageOf(t, "", nil,
			[2]string{history, "2026-12-03T23:00:00+00:00"}, [2]string{snapshot, "2026-12-04T02:00:00+00:00"})})
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, snapshot, obj.key)
	})

	t.Run("since より前の配信だけの頁の次の頁にある、以後の配信を返す", func(t *testing.T) {
		t.Parallel()

		since := utc(t, "2026-12-04T01:00:00Z")
		obj, found, f, err := run(t, &since, map[string]awsResult{
			listObjects(prefix): pageOf(t, "token-mark-1", nil, [2]string{history, "2026-12-03T23:00:00+00:00"}),
			listObjects(prefix) + " --continuation-token token-mark-1": pageOf(t, "", nil, [2]string{snapshot, "2026-12-04T02:00:00+00:00"}),
		})
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, snapshot, obj.key)
		assert.Len(t, f.joined(), 2)
	})

	t.Run("配信の object の LastModified が時刻でなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, _, err := run(t, nil, map[string]awsResult{listObjects(prefix): pageOf(t, "", nil, [2]string{history, "yesterday"})})
		require.ErrorIs(t, err, errAWSResponse)
		assertNoAuditIdentifiers(t, err.Error())
	})

	t.Run("一覧の失敗を返す", func(t *testing.T) {
		t.Parallel()

		_, _, _, err := run(t, nil, map[string]awsResult{listObjects(prefix): ok(`null`)})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_findConfigDelivery(t *testing.T) {
	t.Parallel()

	const (
		tokyo    = auditConfigBase + "ap-northeast-1/"
		virginia = auditConfigBase + "us-east-1/"
		oregon   = auditConfigBase + "us-west-2/"
	)

	found := virginia + "2026/12/7/ConfigHistory/x.json.gz"

	run := func(t *testing.T, since *time.Time, responses map[string]awsResult) (landingObject, bool, *fakeAWS, error) {
		t.Helper()

		f := newFakeAWS(t, responses)
		obj, ok, err := findConfigDelivery(testClient(f), auditLanding, auditAdmin, since)

		return obj, ok, f, err
	}

	t.Run("最初の region に配信が無くても、次の region の配信を見つけ、その先の region は読まない", func(t *testing.T) {
		t.Parallel()

		obj, ok, f, err := run(t, nil, map[string]awsResult{
			listConfigRegions:     regionsOf(auditConfigBase, "ap-northeast-1", "us-east-1", "us-west-2"),
			listObjects(tokyo):    ok(noObjects),
			listObjects(virginia): pageOf(t, "", nil, [2]string{found, replicaCreated}),
		})
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, found, obj.key)
		assert.Equal(t, []string{listConfigRegions, listObjects(tokyo), listObjects(virginia)}, f.joined())
	})

	t.Run("どの region にも配信が無ければ、すべての region を読んでから、無いと返す", func(t *testing.T) {
		t.Parallel()

		_, ok, f, err := run(t, nil, map[string]awsResult{
			listConfigRegions:     regionsOf(auditConfigBase, "ap-northeast-1", "us-east-1"),
			listObjects(tokyo):    pageOf(t, "", nil, [2]string{tokyo + "2026/12/7/OversizedChangeNotification/z", replicaCreated}),
			listObjects(virginia): ok(noObjects),
		})
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Len(t, f.joined(), 3)
	})

	t.Run("region の段が無く、書き込みの確かめのファイルだけなら、無いと返す", func(t *testing.T) {
		t.Parallel()

		_, ok, f, err := run(t, nil, map[string]awsResult{listConfigRegions: regionsOf(auditConfigBase)})
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Equal(t, []string{listConfigRegions}, f.joined())
	})

	t.Run("接頭辞の下に何も無ければ、無いと返す", func(t *testing.T) {
		t.Parallel()

		_, ok, _, err := run(t, nil, map[string]awsResult{listConfigRegions: ok(noObjects)})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	for name, segment := range map[string]string{"region の形でない段": "2026", "大文字の段": "ConfigHistory", "番号の無い段": "us-east", "先頭が5文字の段": "abcde-east-1", "先頭が1文字の段": "a-east-1"} {
		t.Run(name+"が在れば errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, _, err := run(t, nil, map[string]awsResult{
				listConfigRegions:  regionsOf(auditConfigBase, "ap-northeast-1", segment),
				listObjects(tokyo): ok(noObjects),
			})
			require.ErrorIs(t, err, errAWSResponse)
			assertNoAuditIdentifiers(t, err.Error())
		})
	}

	t.Run("region の形でない段が、配信の在る region の後ろに在っても、object を読む前に errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, f, err := run(t, nil, map[string]awsResult{
			listConfigRegions:  regionsOf(auditConfigBase, "ap-northeast-1", "z-invalid"),
			listObjects(tokyo): pageOf(t, "", nil, [2]string{tokyo + "2026/12/7/ConfigHistory/x.json.gz", replicaCreated}),
		})
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{listConfigRegions}, f.joined())
	})

	t.Run("region の object の一覧の失敗を、次の region へ進まずに返す", func(t *testing.T) {
		t.Parallel()

		_, _, f, err := run(t, nil, map[string]awsResult{
			listConfigRegions:  regionsOf(auditConfigBase, "ap-northeast-1", "us-east-1"),
			listObjects(tokyo): ok(`null`),
		})
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, f.joined(), listObjects(virginia))
	})

	t.Run("先頭が4文字の region の名前も region として読む", func(t *testing.T) {
		t.Parallel()

		_, ok, _, err := run(t, nil, map[string]awsResult{
			listConfigRegions: regionsOf(auditConfigBase, "eusc-de-east-1"),
			listObjects(auditConfigBase + "eusc-de-east-1/"): ok(noObjects),
		})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("partition の違う region の名前も region として読む", func(t *testing.T) {
		t.Parallel()

		_, ok, _, err := run(t, nil, map[string]awsResult{
			listConfigRegions: regionsOf(auditConfigBase, "us-gov-west-1", "cn-north-1"),
			listObjects(auditConfigBase + "us-gov-west-1/"): ok(noObjects),
			listObjects(auditConfigBase + "cn-north-1/"):    ok(noObjects),
		})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("since を渡せば、region ごとに日の段をたどり、その日以後の接頭辞だけを読む", func(t *testing.T) {
		t.Parallel()

		since := utc(t, "2026-12-07T15:00:00Z")
		day := func(prefix string, names ...string) awsResult {
			full := make([]string, len(names))
			for i, n := range names {
				full[i] = prefix + n + "/"
			}

			return pageOf(t, "", full)
		}
		obj, ok, f, err := run(t, &since, map[string]awsResult{
			listConfigRegions:                    regionsOf(auditConfigBase, "ap-northeast-1", "us-east-1"),
			listSegments(tokyo):                  day(tokyo, "2025"),
			listSegments(virginia):               day(virginia, "2026"),
			listSegments(virginia + "2026/"):     day(virginia+"2026/", "12"),
			listSegments(virginia + "2026/12/"):  day(virginia+"2026/12/", "5", "6", "7"),
			listObjects(virginia + "2026/12/6/"): pageOf(t, "", nil, [2]string{virginia + "2026/12/6/ConfigHistory/old.json.gz", "2026-12-06T20:00:00+00:00"}),
			listObjects(virginia + "2026/12/7/"): pageOf(t, "", nil, [2]string{found, "2026-12-07T16:00:00+00:00"}),
		})
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, found, obj.key)
		assert.NotContains(t, f.joined(), listObjects(tokyo), "since より前の年しか無い region の object は読まない")
		assert.NotContains(t, f.joined(), listObjects(virginia+"2026/12/5/"))
	})

	t.Run("since を渡したときの日の段の読みの失敗を返す", func(t *testing.T) {
		t.Parallel()

		since := utc(t, "2026-12-07T15:00:00Z")
		_, _, _, err := run(t, &since, map[string]awsResult{
			listConfigRegions:   regionsOf(auditConfigBase, "ap-northeast-1"),
			listSegments(tokyo): pageOf(t, "", []string{tokyo + "ConfigHistory/"}),
		})
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("since 以後の配信がどの region にも無ければ、無いと返す", func(t *testing.T) {
		t.Parallel()

		since := utc(t, "2026-12-07T15:00:00Z")
		_, ok, _, err := run(t, &since, map[string]awsResult{
			listConfigRegions:                 regionsOf(auditConfigBase, "ap-northeast-1"),
			listSegments(tokyo):               pageOf(t, "", []string{tokyo + "2026/"}),
			listSegments(tokyo + "2026/"):     pageOf(t, "", []string{tokyo + "2026/12/"}),
			listSegments(tokyo + "2026/12/"):  pageOf(t, "", []string{tokyo + "2026/12/7/"}),
			listObjects(tokyo + "2026/12/7/"): pageOf(t, "", nil, [2]string{tokyo + "2026/12/7/ConfigHistory/x.json.gz", "2026-12-07T14:59:59+00:00"}),
		})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("region の一覧の失敗は、code と操作の名前だけにして返す", func(t *testing.T) {
		t.Parallel()

		_, _, _, err := run(t, nil, map[string]awsResult{listConfigRegions: fail(t,
			"An error occurred (AccessDenied) when calling the ListObjectsV2 operation: on resource: "+landingARN+"/"+auditConfigBase)})
		require.ErrorIs(t, err, errAWSFailed)
		assertNoAuditIdentifiers(t, err.Error())
	})
}

func Test_checkConfigReplica(t *testing.T) {
	t.Parallel()

	const label = "Config（admin）"

	runDays := func(t *testing.T, responses map[string]awsResult, days int) (string, *fakeAWS, error, error) {
		t.Helper()

		var out bytes.Buffer

		f := newFakeAWS(t, responses)
		rep := newReport(&out, "t")
		obj := landingObject{key: auditConfigKey, created: utc(t, "2026-12-04T01:00:00Z")}
		err := checkConfigReplica(testClient(f), rep, &out, auditTestNames(), label, obj, days)

		return out.String(), f, err, rep.result()
	}

	run := func(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error, error) {
		t.Helper()

		return runDays(t, responses, 365)
	}

	good := func() map[string]awsResult {
		return map[string]awsResult{getReplicaRet: retentionOf("COMPLIANCE", replicaRetainEnd)}
	}

	const (
		replicaLine = label + ": 保管庫の同じ key に replica が在る"
		lockLine    = label + ": replica に保持が付く"
		modeLine    = label + ": replica の保持の mode が COMPLIANCE"
		untilLine   = label + ": replica の保持の期限が、受けの Bucket での作成から 365 日以上"
		originLine  = "  " + label + ": replica の保持の起点は、受けの Bucket での作成から "
	)

	t.Run("replica が COMPLIANCE で作成から365日以上なら4行とも通し、起点を出し、key を出さない", func(t *testing.T) {
		t.Parallel()

		out, f, err, res := run(t, good())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Contains(t, out, originLine+"5m0s\n")
		assertNoAuditIdentifiers(t, out)
		assert.Equal(t, []string{getReplicaRet}, f.joined())
	})

	days := map[string]struct {
		days   int
		ok     bool
		origin string
	}{
		"保持の日数が30なら、365日の replica を通す":   {30, true, "8040h5m0s"},
		"保持の日数が366なら、365日の replica を落とす": {366, false, "-23h55m0s"},
	}

	for name, c := range days {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, _, err, res := runDays(t, good(), c.days)
			require.NoError(t, err)

			line := label + ": replica の保持の期限が、受けの Bucket での作成から " + strconv.Itoa(c.days) + " 日以上"
			assert.Contains(t, out, originLine+c.origin+"\n")

			if c.ok {
				require.NoError(t, res)
				assert.Contains(t, out, "✅ "+line)

				return
			}

			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ "+line)
		})
	}

	expiries := map[string]struct {
		until  string
		ok     bool
		origin string
	}{
		"起点が作成と同じ":       {"2027-12-04T01:00:00+00:00", true, "0s"},
		"起点が作成の59分59秒前":  {"2027-12-04T00:00:01+00:00", true, "-59m59s"},
		"起点が作成のちょうど1時間前": {"2027-12-04T00:00:00+00:00", false, "-1h0m0s"},
		"期限が364日":        {"2027-12-03T01:00:00+00:00", false, "-24h0m0s"},
		"起点が作成の2時間後":     {"2027-12-04T03:00:00+00:00", true, "2h0m0s"},
	}

	for name, c := range expiries {
		t.Run(name+"なら期限の行の判定と起点を出す", func(t *testing.T) {
			t.Parallel()

			out, _, err, res := run(t, with(good(), getReplicaRet, retentionOf("COMPLIANCE", c.until)))
			require.NoError(t, err)
			assert.Contains(t, out, originLine+c.origin+"\n")

			if c.ok {
				require.NoError(t, res)
				assert.Contains(t, out, "✅ "+untilLine)

				return
			}

			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ "+untilLine)
			assert.Contains(t, out, "✅ "+modeLine)
		})
	}

	ngs := map[string]struct {
		responses map[string]awsResult
		ng        string
		lines     int
	}{
		"mode が GOVERNANCE": {with(good(), getReplicaRet, retentionOf("GOVERNANCE", replicaRetainEnd)), modeLine, 5},
		"replica に保持が無い":    {with(good(), getReplicaRet, fail(t, noObjectLock)), lockLine, 2},
		"replica が無い":       {with(good(), getReplicaRet, fail(t, noSuchKey)), replicaLine, 1},
	}

	for name, c := range ngs {
		t.Run(name+"なら、その行だけを NG にし、後の行を出さない", func(t *testing.T) {
			t.Parallel()

			out, _, err, res := run(t, c.responses)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ "+c.ng)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, c.lines, strings.Count(out, "\n")-1, "見出しを除いた行の数")
			assertNoAuditIdentifiers(t, out)
		})
	}

	shapes := map[string]map[string]awsResult{
		"Retention が null":       with(good(), getReplicaRet, ok(`{"Retention":null}`)),
		"RetainUntilDate が時刻でない": with(good(), getReplicaRet, retentionOf("COMPLIANCE", "later")),
		"保持の応答が JSON でない":        with(good(), getReplicaRet, ok(`not-json`)),
	}

	for name, responses := range shapes {
		t.Run(name+"なら確認に通さない", func(t *testing.T) {
			t.Parallel()

			_, _, err, _ := run(t, responses)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("replica の保持の aws の失敗は確認に通さず、key とアカウント ID を出さない", func(t *testing.T) {
		t.Parallel()

		denied := "An error occurred (AccessDenied) when calling the GetObjectRetention operation: on resource \"arn:aws:s3:::" + auditBucket + "/" + auditConfigKey + "\""
		_, _, err, _ := run(t, with(good(), getReplicaRet, fail(t, denied)))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetObjectRetention）")
		assertNoAuditIdentifiers(t, err.Error())
	})
}

// sourceResponses は、admin と log-archive の2つの配信元がどちらも届いている応答。
func sourceResponses(t *testing.T) map[string]awsResult {
	t.Helper()

	return map[string]awsResult{
		getLandingPolicy:  landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(auditLA)),
		listConfigRegions: regionsOf(auditConfigBase, testRegion),
		listConfigObjects: objectsOf(auditConfigKey, replicaCreated),
		getReplicaRet:     retentionOf("COMPLIANCE", replicaRetainEnd),
		listLARegions:     regionsOf(auditLABase, testRegion),
		listLAObjects:     objectsOf(auditLAKey, replicaCreated),
		getLAReplicaRet:   retentionOf("COMPLIANCE", replicaRetainEnd),
	}
}

func Test_checkConfigSource(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, since *time.Time, responses map[string]awsResult) (string, *fakeAWS, error, error) {
		t.Helper()

		var out bytes.Buffer

		f := newFakeAWS(t, responses)
		rep := newReport(&out, "t")
		err := checkConfigSource(testClient(f), rep, &out, auditTestNames(), configSource{"admin", auditAdmin}, 365, since)

		return out.String(), f, err, rep.result()
	}

	t.Run("配信が在り replica がそろえば5行を通し、いつの配信かは見ていないと添える", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := run(t, nil, sourceResponses(t))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Contains(t, out, "✅ Config（admin）が受けの Bucket に配信した object が在る（いつの配信かは見ていない）\n")
		assert.Contains(t, out, "✅ Config（admin）: 保管庫の同じ key に replica が在る\n")
		assertNoAuditIdentifiers(t, out)
	})

	t.Run("配信が無ければ、その行を NG にし、replica を読まない", func(t *testing.T) {
		t.Parallel()

		out, f, err, res := run(t, nil, with(sourceResponses(t), listConfigObjects, ok(noObjects)))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Equal(t, "# t\n❌ Config（admin）が受けの Bucket に配信した object が在る（いつの配信かは見ていない）\n", out)
		assert.NotContains(t, f.joined(), getReplicaRet)
	})

	t.Run("since を渡せば、その時刻を行に出し、それ以後の配信を求める", func(t *testing.T) {
		t.Parallel()

		day := auditConfigBase + testRegion + "/2026/12/04/"
		responses := with(with(with(with(sourceResponses(t),
			listSegments(auditConfigBase+testRegion+"/"), pageOf(t, "", []string{auditConfigBase + testRegion + "/2026/"})),
			listSegments(auditConfigBase+testRegion+"/2026/"), pageOf(t, "", []string{auditConfigBase + testRegion + "/2026/12/"})),
			listSegments(auditConfigBase+testRegion+"/2026/12/"), pageOf(t, "", []string{day})),
			listObjects(day), objectsOf(auditConfigKey, replicaCreated))

		at := utc(t, "2026-12-04T01:00:00Z")
		out, _, err, res := run(t, &at, responses)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ Config（admin）が 2026-12-04T01:00:00Z 以後に受けの Bucket に配信した object が在る\n")

		late := utc(t, "2026-12-04T01:00:01Z")
		out, _, err, res = run(t, &late, responses)
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ Config（admin）が 2026-12-04T01:00:01Z 以後に受けの Bucket に配信した object が在る\n")
	})

	t.Run("since の小数秒は、比べた値のまま行に出す", func(t *testing.T) {
		t.Parallel()

		at := utc(t, "2026-12-04T01:00:00.9Z")
		out, _, err, _ := run(t, &at, with(sourceResponses(t), listSegments(auditConfigBase+testRegion+"/"), ok(noObjects)))
		require.NoError(t, err)
		assert.Contains(t, out, "❌ Config（admin）が 2026-12-04T01:00:00.9Z 以後に受けの Bucket に配信した object が在る\n")
	})

	t.Run("一覧の失敗は確認に通さず、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, _, err, _ := run(t, nil, with(sourceResponses(t), listConfigRegions, ok(`null`)))
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, "# t\n", out)
	})
}

func Test_checkConfigSources(t *testing.T) {
	t.Parallel()

	ids := map[string]string{"admin": auditAdmin, "log-archive": auditLA}

	run := func(t *testing.T, envs []string, responses map[string]awsResult) (string, *fakeAWS, error, error) {
		t.Helper()

		var out bytes.Buffer

		f := newFakeAWS(t, responses)
		rep := newReport(&out, "t")
		err := checkConfigSources(testClient(f), rep, &out, auditTestNames(), envs, ids, 365, nil)

		return out.String(), f, err, rep.result()
	}

	both := []string{"admin", "log-archive"}

	t.Run("配信元がすべて届いていれば、env の名前の行を配信元の数だけ出す", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := run(t, both, sourceResponses(t))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 11, strings.Count(out, "✅"))
		assert.Equal(t, 5, strings.Count(out, "✅ Config（admin）"))
		assert.Equal(t, 5, strings.Count(out, "✅ Config（log-archive）"))
		assert.Less(t, strings.Index(out, "Config（admin）"), strings.Index(out, "Config（log-archive）"), "宣言の順で出す")
		assertNoAuditIdentifiers(t, out)
	})

	missing := map[string]struct {
		key  string
		resp func(t *testing.T) awsResult
		line string
	}{
		"接頭辞に何も無い":                {listConfigRegions, func(*testing.T) awsResult { return ok(noObjects) }, "❌ Config（admin）が受けの Bucket に配信した object が在る"},
		"region の段が無く、直下のファイルだけ":  {listConfigRegions, func(*testing.T) awsResult { return regionsOf(auditConfigBase) }, "❌ Config（admin）が受けの Bucket に配信した object が在る"},
		"object は在るが、replica が無い": {getReplicaRet, func(t *testing.T) awsResult { return fail(t, noSuchKey) }, "❌ Config（admin）: 保管庫の同じ key に replica が在る"},
	}

	for name, c := range missing {
		t.Run("1つの配信元で"+name+"なら NG にし、ほかの配信元の行は出す", func(t *testing.T) {
			t.Parallel()

			out, _, err, res := run(t, both, with(sourceResponses(t), c.key, c.resp(t)))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, c.line)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, 5, strings.Count(out, "✅ Config（log-archive）"))
			assertNoAuditIdentifiers(t, out)
		})
	}

	t.Run("宣言と Bucket Policy の配信元が合わなければ NG にし、配信元ごとの行へ進まない", func(t *testing.T) {
		t.Parallel()

		out, f, err, res := run(t, both, with(sourceResponses(t), getLandingPolicy, landingPolicyOf(t, deliveryOf(auditAdmin))))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.NotContains(t, out, "Config（")
		assert.Equal(t, []string{getLandingPolicy}, f.joined())
	})

	t.Run("宣言の env を解けなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		out, f, err, _ := run(t, []string{"admin", "dev"}, sourceResponses(t))
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, f.calls)
		assert.Equal(t, "# t\n", out)
	})

	t.Run("配信元の読みの失敗は確認に通さず、後の配信元を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err, _ := run(t, both, with(sourceResponses(t), getReplicaRet, fail(t, "An error occurred (AccessDenied) when calling the GetObjectRetention operation: x")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), listLARegions)
	})
}

func Test_auditAccountIDs(t *testing.T) {
	t.Parallel()

	t.Run("資格情報の partition と、組織の管理アカウントで、共有の parameter を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			strings.Replace(accountIDsParam, "arn:aws:", "arn:aws-cn:", 1): accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`),
		})
		got, err := auditAccountIDs(testClient(f), auditCaller{account: auditLA, partition: "aws-cn"}, testProject, orgIdentity{id: auditOrgID, management: auditAdmin})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"admin": auditAdmin, "log-archive": auditLA}, got)
	})

	for name, value := range map[string]string{
		"対応表の log-archive が別のアカウント":                `{"log-archive":"` + stagingProdAccount + `"}`,
		"対応表に log-archive が無い":                     `{"dev":"` + auditLA + `"}`,
		"対応表の log-archive とほかの env の ID が入れ替わっている": `{"log-archive":"` + stagingProdAccount + `","prd":"` + auditLA + `"}`,
	} {
		t.Run(name+"なら errPrecondition で、ID を文に載せない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{accountIDsParam: accountIDsOf(t, value)})
			_, err := auditAccountIDs(testClient(f), auditCaller{account: auditLA, partition: "aws"}, testProject, orgIdentity{id: auditOrgID, management: auditAdmin})
			require.ErrorIs(t, err, errPrecondition)
			assert.NotRegexp(t, `[0-9]{12}`, err.Error())
		})
	}

	t.Run("parameter の読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{accountIDsParam: fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")})
		_, err := auditAccountIDs(testClient(f), auditCaller{account: auditLA, partition: "aws"}, testProject, orgIdentity{id: auditOrgID, management: auditAdmin})
		require.ErrorIs(t, err, errAWSFailed)
	})
}
