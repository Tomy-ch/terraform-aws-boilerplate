package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/cientry"
)

// AWS と GitHub の偽物。どれもネットワークへ出ない。

const (
	testAccount     = "000000000000"
	testRegion      = "ap-northeast-1"
	testBucket      = "proj-log-archive-ops-ledger"
	testExecution   = "e-1"
	testRepo        = "o/r"
	testCommit      = "0123456789abcdef0123456789abcdef01234567"
	planRole        = "arn:aws:iam::" + testAccount + ":role/proj-stg-ci-ops-plan"
	applyRole       = "arn:aws:iam::" + testAccount + ":role/proj-stg-ci-ops-apply"
	verifyRole      = "arn:aws:iam::" + testAccount + ":role/proj-stg-ci-ops-verify"
	testTopic       = "arn:aws:sns:" + testRegion + ":" + testAccount + ":t"
	oidcURL         = "https://pipelines.actions.githubusercontent.com/token?x=1"
	applyRun        = "101"
	approveRun      = "202"
	testManifestKey = "stg/AROAPROJSTGCIOPSPLAN:" + testExecution + "/manifest.json"
)

// apiErr は、AWS が HTTP の応答で返したエラーの偽物です。
type apiErr struct {
	code   string
	status int
	reqID  string
}

func (e apiErr) Error() string                 { return "api error " + e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return "secret message" }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultServer }
func (e apiErr) HTTPStatusCode() int           { return e.status }
func (e apiErr) ServiceRequestID() string      { return e.reqID }

// errNoResponse は、応答の無い失敗（接続の切断・timeout）の偽物です。
var errNoResponse = io.ErrUnexpectedEOF

func withRequestID(id string) middleware.Metadata {
	var md middleware.Metadata
	awsmiddleware.SetRequestIDMetadata(&md, id)

	return md
}

type fakeKMS struct {
	mu        sync.Mutex
	states    map[string]string
	targets   map[string]string
	deletions map[string]time.Time
	sendErr   error
	reads     int
	sends     []string
}

func (f *fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	id := aws.ToString(in.KeyId)
	s, ok := f.states[id]
	if !ok {
		return nil, apiErr{code: "NotFoundException", status: 400, reqID: "req-describe"}
	}
	keyID := id
	if t, ok := f.targets[id]; ok {
		keyID = t
	}
	md := &kmstypes.KeyMetadata{KeyId: aws.String(keyID), KeyState: kmstypes.KeyState(s)}
	if d, ok := f.deletions[keyID]; ok {
		md.DeletionDate = aws.Time(d)
	}

	return &kms.DescribeKeyOutput{KeyMetadata: md, ResultMetadata: withRequestID("req-describe")}, nil
}

func (f *fakeKMS) ScheduleKeyDeletion(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, fmt.Sprintf("ScheduleKeyDeletion %s %d", aws.ToString(in.KeyId), aws.ToInt32(in.PendingWindowInDays)))
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	f.states[aws.ToString(in.KeyId)] = "PendingDeletion"
	days := int32(defaultPendingWindowDays)
	if in.PendingWindowInDays != nil {
		days = *in.PendingWindowInDays
	}
	if f.deletions == nil {
		f.deletions = map[string]time.Time{}
	}
	f.deletions[aws.ToString(in.KeyId)] = testNow.Add(time.Duration(days) * 24 * time.Hour)

	return &kms.ScheduleKeyDeletionOutput{ResultMetadata: withRequestID("req-kms")}, nil
}

func (f *fakeKMS) DeleteAlias(_ context.Context, in *kms.DeleteAliasInput, _ ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, "DeleteAlias "+aws.ToString(in.AliasName))
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	delete(f.states, aws.ToString(in.AliasName))

	return &kms.DeleteAliasOutput{ResultMetadata: withRequestID("req-alias")}, nil
}

type fakeSNS struct {
	mu      sync.Mutex
	topics  map[string]bool
	sendErr error
	reads   int
	sends   []string
}

func (f *fakeSNS) GetTopicAttributes(_ context.Context, in *sns.GetTopicAttributesInput, _ ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if !f.topics[aws.ToString(in.TopicArn)] {
		return nil, apiErr{code: "NotFound", status: 404, reqID: "req-get"}
	}

	return &sns.GetTopicAttributesOutput{ResultMetadata: withRequestID("req-get")}, nil
}

func (f *fakeSNS) DeleteTopic(_ context.Context, in *sns.DeleteTopicInput, _ ...func(*sns.Options)) (*sns.DeleteTopicOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, "DeleteTopic "+aws.ToString(in.TopicArn))
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	delete(f.topics, aws.ToString(in.TopicArn))

	return &sns.DeleteTopicOutput{ResultMetadata: withRequestID("req-sns")}, nil
}

type fakeObject struct {
	key, version string
	body         []byte
}

// fakeLedger は、版を持つ Bucket の偽物です。`If-None-Match: *` の書き込みは既に在る key を 412 で拒む。failPut と
// failGet は key に当てて失敗を作る。pageSize が正なら一覧を頁に分ける。
type fakeLedger struct {
	mu       sync.Mutex
	objects  []fakeObject
	seq      int
	failPut  func(key string) error
	failGet  func(key string) error
	markers  bool
	pageSize int
	lists    int
	gets     int
}

func (f *fakeLedger) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := aws.ToString(in.Key)
	if f.failPut != nil {
		if err := f.failPut(key); err != nil {
			return nil, err
		}
	}
	if aws.ToString(in.IfNoneMatch) == "*" && slices.ContainsFunc(f.objects, func(o fakeObject) bool { return o.key == key }) {
		return nil, apiErr{code: "PreconditionFailed", status: http.StatusPreconditionFailed}
	}
	body, _ := io.ReadAll(in.Body)
	f.seq++
	v := "v" + strconv.Itoa(f.seq)
	f.objects = append(f.objects, fakeObject{key: key, version: v, body: body})

	return &s3.PutObjectOutput{VersionId: aws.String(v)}, nil
}

func (f *fakeLedger) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	key := aws.ToString(in.Key)
	if f.failGet != nil {
		if err := f.failGet(key); err != nil {
			return nil, err
		}
	}
	for _, o := range f.objects {
		if o.key == key && o.version == aws.ToString(in.VersionId) {
			return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(o.body)), VersionId: aws.String(o.version)}, nil
		}
	}

	return nil, apiErr{code: "NoSuchVersion", status: 404}
}

func (f *fakeLedger) ListObjectVersions(_ context.Context, in *s3.ListObjectVersionsInput, _ ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	var all []fakeObject
	for _, o := range f.objects {
		if strings.HasPrefix(o.key, aws.ToString(in.Prefix)) {
			all = append(all, o)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].key < all[j].key })
	start, _ := strconv.Atoi(aws.ToString(in.KeyMarker))
	end := len(all)
	if f.pageSize > 0 && start+f.pageSize < end {
		end = start + f.pageSize
	}
	out := &s3.ListObjectVersionsOutput{IsTruncated: aws.Bool(end < len(all))}
	if end < len(all) {
		out.NextKeyMarker = aws.String(strconv.Itoa(end))
	}
	for _, o := range all[start:end] {
		out.Versions = append(out.Versions, s3types.ObjectVersion{Key: aws.String(o.key), VersionId: aws.String(o.version)})
	}
	if f.markers {
		out.DeleteMarkers = []s3types.DeleteMarkerEntry{{Key: aws.String("x")}}
	}

	return out, nil
}

func (f *fakeLedger) body(t *testing.T, key string) []byte {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.objects {
		if o.key == key {
			return o.body
		}
	}
	t.Fatalf("記録 %s がありません", key)

	return nil
}

func (f *fakeLedger) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.objects))
	for _, o := range f.objects {
		out = append(out, o.key)
	}

	return out
}

type fakeTrail struct {
	mu     sync.Mutex
	pages  map[string][][]cttypes.Event
	err    error
	calls  []string
	inputs []trailQuery
}

type trailQuery struct {
	Key, Value, Token string
	Start, End        time.Time
}

func (f *fakeTrail) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := aws.ToString(in.LookupAttributes[0].AttributeValue)
	f.calls = append(f.calls, key+"@"+aws.ToString(in.NextToken))
	f.inputs = append(f.inputs, trailQuery{
		Key: string(in.LookupAttributes[0].AttributeKey), Value: key, Token: aws.ToString(in.NextToken),
		Start: aws.ToTime(in.StartTime), End: aws.ToTime(in.EndTime),
	})
	if f.err != nil {
		return nil, f.err
	}
	pages := f.pages[key]
	i, _ := strconv.Atoi(aws.ToString(in.NextToken))
	if i >= len(pages) {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	out := &cloudtrail.LookupEventsOutput{Events: pages[i]}
	if i+1 < len(pages) {
		out.NextToken = aws.String(strconv.Itoa(i + 1))
	}

	return out, nil
}

type fakeSTS struct {
	err error
	arn string
	// `nil` のときは role 名とセッション名から `AssumedRoleId` を組む。
	assumedID *string
	keys      []string
	calls     []sts.AssumeRoleWithWebIdentityInput
	mu        sync.Mutex
}

func (f *fakeSTS) AssumeRoleWithWebIdentity(_ context.Context, in *sts.AssumeRoleWithWebIdentityInput, _ ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, *in)
	if f.err != nil {
		return nil, f.err
	}
	role := aws.ToString(in.RoleArn)
	name := role[strings.LastIndex(role, "/")+1:]
	arn := "arn:aws:sts::" + testAccount + ":assumed-role/" + name + "/" + aws.ToString(in.RoleSessionName)
	if f.arn != "" {
		arn = f.arn
	}

	assumedID := "AROA" + strings.ToUpper(strings.ReplaceAll(name, "-", "")) + ":" + aws.ToString(in.RoleSessionName)
	if f.assumedID != nil {
		assumedID = *f.assumedID
	}

	keyID := "AK-" + name
	if len(f.keys) > 0 {
		keyID, f.keys = f.keys[0], f.keys[1:]
	}

	return &sts.AssumeRoleWithWebIdentityOutput{
		AssumedRoleUser: &ststypes.AssumedRoleUser{Arn: aws.String(arn), AssumedRoleId: aws.String(assumedID)},
		Credentials: &ststypes.Credentials{
			AccessKeyId: aws.String(keyID), SecretAccessKey: aws.String("secret"), SessionToken: aws.String("token"),
			Expiration: aws.Time(testNow.Add(time.Hour)),
		},
	}, nil
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

// world は、偽物の AWS と GitHub を持つ、1つの env の1つの実行の場です。name は env の名前です。
type world struct {
	name    string
	dir     string
	clock   time.Time
	kms     *fakeKMS
	sns     *fakeSNS
	ledger  *fakeLedger
	trail   *fakeTrail
	trails  map[string]*fakeTrail
	sts     *fakeSTS
	github  map[string]string
	env     map[string]string
	claims  map[string]any
	regions string
	// paths は、GitHub の REST へ送った要求の path を、送った順に持つ。
	paths []string
	mu    sync.Mutex
}

const testControl = `{"version":1,"rules":[
{"id":"read-key","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":"鍵を読む"},
{"id":"read-topic","match":["sns","get-topic-attributes","--topic-arn","*"],"action":"allow","reason":"topic を読む"},
{"id":"reread-key","match":["kms","describe-key","--key-id","*"],"action":"allow","phase":"apply","reason":"鍵を読み直す"},
{"id":"reread-topic","match":["sns","get-topic-attributes","--topic-arn","*"],"action":"allow","phase":"apply","reason":"topic を読み直す"},
{"id":"del-key","match":["kms","schedule-key-deletion","--key-id","*","--pending-window-in-days","*"],"action":"allow","phase":"apply","reason":"鍵の削除を予約する"},
{"id":"del-alias","match":["kms","delete-alias","--alias-name","*"],"action":"allow","phase":"apply","reason":"alias を消す"},
{"id":"del-topic","match":["sns","delete-topic","--topic-arn","*"],"action":"approve","phase":"apply","reason":"topic を消す"}
]}`

// testMergeControl は、デプロイブランチの merge を承認とする env の場の制御ファイルです。topic の削除を、その env には
// allow で、承認者を持つ env には approve で許し、2つのルールの env を交差させない（ADR-0606 決定12）。
const testMergeControl = `{"version":1,"rules":[
{"id":"read-key","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":"鍵を読む"},
{"id":"read-topic","match":["sns","get-topic-attributes","--topic-arn","*"],"action":"allow","reason":"topic を読む"},
{"id":"reread-key","match":["kms","describe-key","--key-id","*"],"action":"allow","phase":"apply","reason":"鍵を読み直す"},
{"id":"reread-topic","match":["sns","get-topic-attributes","--topic-arn","*"],"action":"allow","phase":"apply","reason":"topic を読み直す"},
{"id":"del-key","match":["kms","schedule-key-deletion","--key-id","*","--pending-window-in-days","*"],"action":"allow","phase":"apply","reason":"鍵の削除を予約する"},
{"id":"del-alias","match":["kms","delete-alias","--alias-name","*"],"action":"allow","phase":"apply","reason":"alias を消す"},
{"id":"del-topic-dev","match":["sns","delete-topic","--topic-arn","*"],"action":"allow","phase":"apply","env":["dev"],"reason":"dev の topic を消す"},
{"id":"del-topic","match":["sns","delete-topic","--topic-arn","*"],"action":"approve","phase":"apply","env":["stg","prd"],"reason":"topic を消す"}
]}`

// testBranches は、分岐のパターンの宣言（branchdecl.File）の形です。
const testBranches = `{
"deploy": [
{ "branch": "production", "env": "prd", "from": ["release/"], "release_base": true, "after": ["develop", "staging"] },
{ "branch": "staging", "env": "stg", "from": ["release/"] },
{ "branch": "develop", "env": "dev", "from": ["release/"] }
],
"lines": { "release": "release/", "hotfix": "hotfix/" },
"line_version": "v<major>.<minor>.<patch>",
"revert": "revert/"
}`

// テストの dev の場の、デプロイブランチの run の claim の値です。
const (
	testDeployRef = "refs/heads/develop"
	testRunSHA    = "89abcdef0123456789abcdef0123456789abcdef"
	testActor     = "owner"
)

// testRegionSet は、modules/default-regions の outputs.tf の形の、リージョンの集合の宣言です。
const testRegionSet = `output "by_partition" {
	value = {
		aws = toset(["` + testRegion + `", "us-east-1"])
	}
}
`

const testMigration = `{"version":1,"basis":{"removed_by":12},"lines":[
["kms","schedule-key-deletion","--key-id","k1","--pending-window-in-days","7"],
["sns","delete-topic","--topic-arn","` + testTopic + `"]
]}`

// newWorld は、承認者を持つ env（stg）の場です。
func newWorld(t *testing.T) *world {
	t.Helper()

	return newWorldIn(t, "stg")
}

// newWorldIn は、env の場です。role・manifest の key・workflow・environment の名前は env から組む。
func newWorldIn(t *testing.T, env string) *world {
	t.Helper()

	w := &world{
		name:   env,
		dir:    t.TempDir(),
		clock:  testNow,
		kms:    &fakeKMS{states: map[string]string{"k1": "Enabled", "alias/a": "Enabled"}, targets: map[string]string{"alias/a": "k2"}},
		sns:    &fakeSNS{topics: map[string]bool{testTopic: true}},
		ledger: &fakeLedger{},
		trail:  &fakeTrail{pages: map[string][][]cttypes.Event{}},
		sts:    &fakeSTS{},
		github: map[string]string{
			"/repos/o/r/actions/runs/" + applyRun + "/approvals":   `[{"state":"approved","environments":[{"name":"` + env + `-ops-apply"}],"user":{"login":"owner"}}]`,
			"/repos/o/r/actions/runs/" + approveRun + "/approvals": `[{"state":"approved","environments":[{"name":"` + env + `-ops-approve"}],"user":{"login":"owner"}}]`,
		},
		claims: map[string]any{"run_id": applyRun, "run_attempt": "1", "repository": testRepo, "environment": env + "-ops-apply"},
		env: map[string]string{
			"ACTIONS_ID_TOKEN_REQUEST_URL": oidcURL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "bearer-x",
			"GITHUB_TOKEN": "gh-x",
		},
	}
	w.write(t, "control.json", testControl)
	w.write(t, "ops/migration.json", testMigration)
	w.write(t, "regions.tf", testRegionSet)
	w.write(t, branchdecl.File, testBranches)
	if cientry.OpsMergeApproved(env) {
		// environment の承認を読めば 404 で落ちるよう、承認の応答を置かない。
		w.github = map[string]string{}
		w.claims["ref"], w.claims["sha"], w.claims["actor"] = testDeployRef, testRunSHA, testActor
		w.write(t, "control.json", testMergeControl)
	}

	return w
}

// token は、claims を payload に持つ JWT の形の token です（署名は検証されない）。呼び手は w.mu を持つ。
func (w *world) token() string {
	payload, _ := json.Marshal(w.claims)

	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func (w *world) write(t *testing.T, name, body string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(w.dir, name)), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(w.dir, name), []byte(body), 0o600))
}

func (w *world) deps() deps {
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if strings.HasSuffix(r.URL.Host, oidcHostSuffix) {
			if r.Header.Get("Authorization") != "bearer bearer-x" || r.URL.Query().Get("audience") != oidcAudience {
				return jsonResponse(http.StatusUnauthorized, `{}`), nil
			}

			return jsonResponse(http.StatusOK, `{"value":"`+w.token()+`"}`), nil
		}
		w.paths = append(w.paths, r.URL.Path)
		if body, ok := w.github[r.URL.Path]; ok && r.Header.Get("Authorization") == "Bearer gh-x" {
			return jsonResponse(http.StatusOK, body), nil
		}

		return jsonResponse(http.StatusNotFound, `{}`), nil
	})}

	return deps{
		now: func() time.Time {
			w.mu.Lock()
			defer w.mu.Unlock()

			return w.clock
		},
		getenv: func(k string) string { return w.env[k] },
		http:   client,
		sts:    func(string) stsAPI { return w.sts },
		services: func(region string, _ session) services {
			w.mu.Lock()
			defer w.mu.Unlock()
			trail := w.trail
			if t, ok := w.trails[region]; ok {
				trail = t
			}

			return services{kms: w.kms, sns: w.sns, ledger: w.ledger, trail: trail}
		},
		selfDigest: func() (string, error) { return "md", nil },
		sleep:      func(context.Context, time.Duration) error { return nil },
	}
}

// role は、env の用途 kind（plan・apply・verify）の role の ARN です。
func (w *world) role(kind string) string {
	return "arn:aws:iam::" + testAccount + ":role/proj-" + w.name + "-ci-ops-" + kind
}

// manifestKey は、plan が置く manifest の key です（偽の STS が role の名前から組む AssumedRoleId の下）。
func (w *world) manifestKey() string {
	return w.name + "/AROAPROJ" + strings.ToUpper(strings.ReplaceAll(w.name, "-", "")) + "CIOPSPLAN:" + testExecution + "/manifest.json"
}

func (w *world) common(role string) commonFlags {
	return commonFlags{Env: w.name, ExecutionID: testExecution, Control: "control.json", Bucket: testBucket, Region: testRegion, RoleARN: role}
}

func (w *world) planFlags() planFlags {
	regions := w.regions
	if regions == "" {
		regions = testRegion
	}

	return planFlags{commonFlags: w.common(w.role("plan")), Regions: regions, AllowedRegionsFile: "regions.tf", Migration: "ops/migration.json", ApplyRoleARN: w.role("apply"), Repository: testRepo, Commit: testCommit}
}

func (w *world) plan(t *testing.T) (digest, version string) {
	t.Helper()

	var out bytes.Buffer
	require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps()))
	for _, line := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "manifest_digest="); ok {
			digest = v
		}
		if v, ok := strings.CutPrefix(line, "manifest_version_id="); ok {
			version = v
		}
	}
	w.approveTitle(t)

	return digest, version
}

func (w *world) approveTitle(t *testing.T) {
	t.Helper()

	apply, approve := w.titles(t)
	w.setRun(applyRun, apply, "in_progress", "")
	w.setRun(approveRun, approve, "completed", "success")
}

func (w *world) titles(t *testing.T) (apply, approve string) {
	t.Helper()

	body := w.ledger.body(t, w.manifestKey())
	m := w.manifest(t)
	head := w.name + " " + testExecution + " " + digestOf(body) + " v1"
	words := []string{"ops-approve", head}
	for _, l := range m.Lines {
		if l.Action == actionApprove {
			ld, err := lineDigest(l)
			require.NoError(t, err)
			words = append(words, ld)
		}
	}

	return "ops-apply " + head, strings.Join(words, " ")
}

func (w *world) setRun(id, title, status, conclusion string) {
	body, _ := json.Marshal(map[string]any{
		"display_title": title, "status": status, "conclusion": conclusion, "repository": map[string]any{"full_name": testRepo},
		"event": "workflow_dispatch", "run_attempt": 1, "path": opsWorkflowPath(w.name),
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	w.github["/repos/o/r/actions/runs/"+id] = string(body)
}

func (w *world) setRunField(t *testing.T, id, key string, value any) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var run map[string]any
	require.NoError(t, json.Unmarshal([]byte(w.github["/repos/o/r/actions/runs/"+id]), &run))
	run[key] = value
	body, err := json.Marshal(run)
	require.NoError(t, err)
	w.github["/repos/o/r/actions/runs/"+id] = string(body)
}

func (w *world) dropRunField(t *testing.T, id, key string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var run map[string]any
	require.NoError(t, json.Unmarshal([]byte(w.github["/repos/o/r/actions/runs/"+id]), &run))
	delete(run, key)
	body, err := json.Marshal(run)
	require.NoError(t, err)
	w.github["/repos/o/r/actions/runs/"+id] = string(body)
}

// applyFlags は、apply の起動の値です。デプロイブランチの merge を承認とする env では再確認の run を渡さない。
func (w *world) applyFlags(digest, version string) applyFlags {
	f := applyFlags{commonFlags: w.common(w.role("apply")), ManifestKey: w.manifestKey(), Digest: digest, VersionID: version, Repository: testRepo, RunID: applyRun, ApproveRunID: approveRun}
	if cientry.OpsMergeApproved(w.name) {
		f.ApproveRunID = ""
	}

	return f
}

func (w *world) githubPaths() []string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return slices.Clone(w.paths)
}

func (w *world) manifest(t *testing.T) manifest {
	t.Helper()

	m, err := decodeManifest(w.ledger.body(t, w.manifestKey()))
	require.NoError(t, err)

	return m
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.clock = w.clock.Add(d)
}

// putManifest は、m を manifest の key の新しい版として置き、その digest と版 ID を返します（plan を経ない manifest）。
func (w *world) putManifest(t *testing.T, m manifest) (digest, version string) {
	t.Helper()

	body, err := encodeManifest(m)
	require.NoError(t, err)
	w.ledger.mu.Lock()
	defer w.ledger.mu.Unlock()
	w.ledger.seq++
	version = "v" + strconv.Itoa(w.ledger.seq)
	w.ledger.objects = append(w.ledger.objects, fakeObject{key: w.manifestKey(), version: version, body: body})

	return digestOf(body), version
}

// putAttempt は、manifest の digest と版 ID への承認の記録 rec を持つ、終えた試行 1 の開始・承認・終了の記録を置きます。
func (w *world) putAttempt(t *testing.T, rec approvalRecord) {
	t.Helper()

	body, err := canonicalJSON(rec)
	require.NoError(t, err)
	w.putAttemptBody(t, body, rec.ManifestDigest, rec.RunID)
}

// putAttemptBody は、承認の記録の字面 body をそのまま置き、manifest の digest と run の ID を持つ、終えた試行 1 の開始と
// 終了の記録を置きます。開始の記録の承認の digest は、置いた字面の digest です。
func (w *world) putAttemptBody(t *testing.T, body []byte, digest, runID string) {
	t.Helper()

	lg := ledger{api: w.ledger, bucket: testBucket}
	prefix := w.name + "/" + testExecution + "/attempt-1/"
	_, err := lg.put(context.Background(), prefix+"approval.json", body)
	require.NoError(t, err)
	require.NoError(t, lg.putJSON(context.Background(), prefix+"start.json", attemptStartRecord{
		Attempt: 1, ManifestDigest: digest, RunID: runID, ApprovalDigest: digestOf(body), SessionARN: "s", AccessKeyID: "k",
		Started: testNow.Add(-2 * time.Hour).Format(time.RFC3339Nano), CredentialExpiry: testNow.Add(-time.Hour).Format(time.RFC3339Nano),
	}))
	require.NoError(t, lg.putJSON(context.Background(), prefix+"end.json", attemptEndRecord{Attempt: 1, Ended: testNow.Add(-90 * time.Minute).Format(time.RFC3339Nano)}))
}

// putDeployBranchAttempt は、宣言のデプロイブランチの ref の、デプロイブランチの形の承認の記録を持つ、前の試行を置きます。
func (w *world) putDeployBranchAttempt(t *testing.T, digest, version string) {
	t.Helper()

	w.putDeployBranchAttemptOn(t, digest, version, testDeployRef)
}

// putDeployBranchAttemptOn は、ref の、デプロイブランチの形の承認の記録を持つ、前の試行を置きます。
func (w *world) putDeployBranchAttemptOn(t *testing.T, digest, version, ref string) {
	t.Helper()

	w.putAttempt(t, approvalRecord{
		ManifestDigest: digest, VersionID: version, Environment: w.name + "-ops-apply", Basis: basisDeployBranch, RunID: "303",
		Ref: ref, SHA: testRunSHA, Actor: testActor,
	})
}

// putEnvironmentAttempt は、environment の承認者の形の承認の記録を持つ、前の試行を置きます。
func (w *world) putEnvironmentAttempt(t *testing.T, digest, version string) {
	t.Helper()

	w.putAttempt(t, approvalRecord{
		ManifestDigest: digest, VersionID: version, Environment: w.name + "-ops-apply", Basis: basisEnvironment, RunID: "303",
		Approver: "owner", Reconfirmations: []reconfirmation{},
	})
}

// refFor は、env の承認の記録の照合に渡す、宣言のデプロイブランチの ref です（承認者を持つ env では空）。
func refFor(env string) string {
	if cientry.OpsMergeApproved(env) {
		return testDeployRef
	}

	return ""
}
