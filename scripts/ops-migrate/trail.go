package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// `LookupEvents` はアカウントとリージョンごとに毎秒2要求まで。
const lookupInterval = 500 * time.Millisecond

var trailServices = map[string]string{
	"kms.amazonaws.com": "kms",
	"sns.amazonaws.com": "sns",
	"s3.amazonaws.com":  "s3api",
}

// verifyFlags は、verify の起動の値です。Lag は CloudTrail の配信を待つ猶予、LedgerKeyARN は証跡の鍵の ARN です。
// LookupEvents を引くリージョンは、plan が manifest に置いた集合（Regions）に従う。
type verifyFlags struct {
	commonFlags
	ManifestKey  string
	Lag          time.Duration
	LedgerKeyARN string
}

// 証跡の鍵は log-archive アカウントにあるため、manifest と照合するのは partition だけとする。
var kmsKeyARNPattern = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]{1,128}$`)

// ledgerScope は、照合から除く、機構の記録の書き込みと読み取りに伴う KMS の event の範囲です。Prefix は、照らしている
// 実行の記録の object の ARN の接頭辞（arn:<partition>:s3:::<bucket>/<env>/<実行 ID>/）、Manifest は、その実行の manifest の
// object の ARN（接頭辞の外の、plan の session の AssumedRoleId の下）です。
type ledgerScope struct {
	Prefix   string
	Manifest string
	KeyARN   string
}

// runVerify は、記録した試行と plan の session の窓の CloudTrail の管理 event を、名指したリージョンのすべてから引き、
// 承認行と両方向に照らします（ADR-0606 決定17）。manifest の制御ファイルの digest と試行の記録（承認の記録を含む）を
// 先に照らす。一致でない行か承認行の無い要求が在れば errVerifyFindings、それが無く配信を待つ間の行か plan の
// session が在れば errVerifyPending です。配信を待ち終えて plan の session の event が0件なら errTrail です。
func runVerify(ctx context.Context, f verifyFlags, workdir string, out io.Writer, d deps) error {
	if err := f.validate(); err != nil {
		return err
	}
	a, err := openAudit(ctx, f, workdir, d)
	if err != nil {
		return err
	}
	in, err := verifyInputOf(a.m, a.hist)
	if err != nil {
		return err
	}
	in.PlanRules, in.Env, in.Region, in.Now, in.Lag = a.ctl.rules, f.Env, a.m.Region, d.now(), f.Lag
	if in.Events, err = collectEvents(ctx, d, a, in.Sessions); err != nil {
		return err
	}
	if err := checkEventIDs(in.Events); err != nil {
		return err
	}
	planPending, err := planPendingOf(in)
	if err != nil {
		return err
	}

	res := verify(in)
	lines, _ := publicReport(a.m, res)
	for _, l := range lines {
		if _, err := fmt.Fprintln(out, l); err != nil {
			return xerrors.Wrap(errOutput, "照合の結果を出せません")
		}
	}

	return verdictOf(res, planPending)
}

// validate は、verify の起動の値の形を確かめます。
func (f verifyFlags) validate() error {
	switch {
	case !validManifestKey(f.ManifestKey, f.Env, f.ExecutionID):
		return xerrors.Wrap(errUsage, "-manifest-key が、env と実行 ID の manifest の key の形ではありません")
	case f.Lag < 0:
		return xerrors.Wrap(errUsage, "-lag は負にできません")
	case !kmsKeyARNPattern.MatchString(f.LedgerKeyARN):
		return xerrors.Wrap(errUsage, "-ledger-key-arn の形が誤っています")
	}

	return nil
}

// audit は、verify が照らし終えた manifest と試行の記録と、CloudTrail を引く口です。
type audit struct {
	ctl     loadedControl
	s       session
	m       manifest
	hist    []attemptLog
	regions []string
	scope   ledgerScope
}

// openAudit は、当時の制御ファイルと manifest と試行の記録（承認の記録を含む）を読んで照らし、引くリージョンと、除く
// 機構の記録の範囲を決めます。承認の記録の無い試行（開始の記録の後、承認の記録の前に止まった試行）は、承認を照らせない
// ので errNotApproved です。
func openAudit(ctx context.Context, f verifyFlags, workdir string, d deps) (audit, error) {
	var a audit
	var err error
	if a.ctl, err = auditControl(workdir, f.Control); err != nil {
		return audit{}, err
	}
	var ref string
	if cientry.OpsMergeApproved(f.Env) {
		if ref, err = deployRef(workdir, f.Env); err != nil {
			return audit{}, err
		}
	}
	if a.s, err = assumeRole(ctx, d, f.Region, f.RoleARN, f.ExecutionID); err != nil {
		return audit{}, err
	}
	lg := ledger{api: d.services(f.Region, a.s).ledger, bucket: f.Bucket}
	m, body, version, err := readAuditManifest(ctx, lg, f)
	if err != nil {
		return audit{}, err
	}
	a.m, a.regions = m, m.Regions
	if got := kmsKeyARNPattern.FindStringSubmatch(f.LedgerKeyARN); got[1] != m.Partition {
		return audit{}, xerrors.Wrap(errUsage, "-ledger-key-arn の partition が manifest と違います")
	}
	objects := "arn:" + m.Partition + ":s3:::" + f.Bucket + "/"
	a.scope = ledgerScope{Prefix: objects + f.Env + "/" + f.ExecutionID + "/", Manifest: objects + f.ManifestKey, KeyARN: f.LedgerKeyARN}
	if m.ControlDigest != a.ctl.digest {
		return audit{}, xerrors.Wrap(errMismatch, "制御ファイルが manifest の制御ファイルの digest と違います")
	}
	if a.hist, err = readHistory(ctx, lg, f.Env, f.ExecutionID); err != nil {
		return audit{}, err
	}
	if err := validateHistory(a.hist, m, digestOf(body), version, f.Env, ref); err != nil {
		return audit{}, err
	}
	if slices.ContainsFunc(a.hist, func(h attemptLog) bool { return h.Approval == nil }) {
		return audit{}, xerrors.Wrap(errNotApproved, "承認の記録の無い試行があります")
	}

	return a, nil
}

// readAuditManifest は、manifest の唯一の版を読み、行を持ち、起動の env と実行 ID のものであることを確かめて、本体と版 ID
// と共に返します。
func readAuditManifest(ctx context.Context, lg ledger, f verifyFlags) (manifest, []byte, string, error) {
	body, version, err := lg.only(ctx, f.ManifestKey)
	if err != nil {
		return manifest{}, nil, "", err
	}
	m, err := loadManifest(body, f.ManifestKey, f.Env, f.ExecutionID)
	switch {
	case err != nil:
		return manifest{}, nil, "", err
	case len(m.Lines) == 0:
		return manifest{}, nil, "", xerrors.Wrap(errManifest, "manifest に行がありません")
	case m.Env != f.Env || m.ExecutionID != f.ExecutionID:
		return manifest{}, nil, "", xerrors.Wrap(errMismatch, "manifest の env・実行 ID が起動の値と違います")
	}

	return m, body, version, nil
}

func collectEvents(ctx context.Context, d deps, a audit, sessions []trailSession) ([]trailEvent, error) {
	var events []trailEvent
	budget := ledgerBudget{}
	for _, region := range a.regions {
		trail, p := d.services(region, a.s).trail, &pacer{}
		for _, sess := range sessions {
			evs, err := lookupSession(ctx, d, trail, p, sess, region, a.scope, budget)
			if err != nil {
				return nil, err
			}
			events = append(events, evs...)
		}
	}

	return events, nil
}

// lookupSession は、region で session の窓（開始を秒へ切り下げ、終わりを秒へ切り上げる）の event を引き、照合の形に
// します。機構の記録に伴う KMS の event は、budget の上限まで除く。除く枠を使えるのは session の窓（sessionOf）の中の
// event だけで、問い合わせの終わりの切り上げで入った窓の外の event は除かずに返す（照合が窓の外として外す）。
func lookupSession(ctx context.Context, d deps, trail trailAPI, p *pacer, sess trailSession, region string, scope ledgerScope, budget ledgerBudget) ([]trailEvent, error) {
	raw, err := lookupEvents(ctx, d, trail, p, sess.AccessKeyID, sess.Start.Truncate(time.Second), ceilSecond(windowEnd(sess)))
	if err != nil {
		return nil, err
	}
	var events []trailEvent
	for _, e := range raw {
		b := budget
		if _, in := sessionOf([]trailSession{sess}, trailEvent{AccessKeyID: sess.AccessKeyID, Time: aws.ToTime(e.EventTime)}); !in {
			b = nil
		}
		ev, keep, err := trailEventOf(e, region, scope, b)
		if err != nil {
			return nil, err
		}
		if keep {
			events = append(events, ev)
		}
	}

	return events, nil
}

// planPendingOf は、plan の session の窓に置いた event が0件のとき、配信を待つ間なら真を返し、待ち終えたなら errTrail
// です（plan の session は前提を必ず読むので、0件なら引けていない）。
func planPendingOf(in verifyInput) (bool, error) {
	plan := in.Sessions[0]
	if slices.ContainsFunc(in.Events, func(ev trailEvent) bool {
		got, ok := sessionOf(in.Sessions, ev)

		return ok && got.Phase == phasePlan
	}) {
		return false, nil
	}
	if in.Now.Before(plan.Start.Add(in.Lag)) {
		return true, nil
	}

	return false, xerrors.Wrap(errTrail, "plan の session の要求が CloudTrail に見つかりません")
}

// verdictOf は、照合の結果から verify の終わり方を決めます。一致でない行か承認行の無い要求が在れば errVerifyFindings、
// それが無く配信を待つ間の行か読み取りか plan の session が在れば errVerifyPending です。
func verdictOf(res verifyResult, planPending bool) error {
	switch {
	case res.Counts[stateMissingID]+res.Counts[stateMultiple]+res.Counts[stateUnapproved] > 0:
		return xerrors.Wrap(errVerifyFindings, "一致でない行か、承認行の無い要求があります")
	case res.Counts[statePending] > 0 || planPending:
		return xerrors.Wrap(errVerifyPending, "配信を待つ間の行か読み取りか plan の session があります")
	}

	return nil
}

func parseRegions(s, manifestRegion string) ([]string, error) {
	regions := strings.Split(s, ",")
	if err := checkRegionList(regions, manifestRegion); err != nil {
		return nil, err
	}

	return regions, nil
}

func checkRegionList(regions []string, manifestRegion string) error {
	for i, r := range regions {
		if !regionFlagPattern.MatchString(r) || slices.Contains(regions[:i], r) {
			return xerrors.Wrap(errUsage, "-regions の形が誤っているか重複しています")
		}
	}
	if !slices.Contains(regions, manifestRegion) {
		return xerrors.Wrap(errUsage, "-regions が manifest の region を含みません")
	}

	return nil
}

// checkEventIDs は、同じ EventID の event が同じ中身であることを確かめます。違えば、どちらを照らすか決められないので
// errTrail です。
func checkEventIDs(events []trailEvent) error {
	seen := map[string]trailEvent{}
	for _, ev := range events {
		if prev, ok := seen[ev.EventID]; ok && !reflect.DeepEqual(prev, ev) {
			return xerrors.Wrap(errTrail, "同じ EventID の event の中身が食い違います")
		}
		seen[ev.EventID] = ev
	}

	return nil
}

// `LookupEvents` の問い合わせの終端だけを丸め、照合する窓の終端には記録の時刻を使う。
func ceilSecond(t time.Time) time.Time {
	if f := t.Truncate(time.Second); !f.Equal(t) {
		return f.Add(time.Second)
	}

	return t
}

// verifyInputOf は、manifest の plan の session と、検証した試行の記録（validateHistory）から、照合の session と送った
// 行と、読み取りの許しを組みます。意図の在る行を送った行とし（結果の無い行は要求 ID も要求の数も無い）、送らなかった
// と記録した行と、事後の読み取りで解決した行は送った行にしない。読み取りの許しは、apply が読む前に置いた読み取りの
// 記録の数だけとする。
func verifyInputOf(m manifest, hist []attemptLog) (verifyInput, error) {
	var in verifyInput
	started, err1 := time.Parse(time.RFC3339Nano, m.PlanSession.Started)
	expiry, err2 := time.Parse(time.RFC3339Nano, m.PlanSession.CredentialExpiry)
	if err1 != nil || err2 != nil || m.PlanSession.AccessKeyID == "" {
		return verifyInput{}, xerrors.Wrap(errManifest, "plan の session の記録を読めません")
	}
	in.Sessions = append(in.Sessions, trailSession{Phase: phasePlan, AccessKeyID: m.PlanSession.AccessKeyID, Start: started, CredentialExpiry: expiry})

	for _, h := range hist {
		a := h
		s, err := attemptSession(&a)
		if err != nil {
			return verifyInput{}, err
		}
		in.Sessions = append(in.Sessions, s)
		for n := 1; n <= len(m.Lines); n++ {
			in.Reads = append(in.Reads, lineReads(&a, n)...)
			if l, ok := lineSent(&a, n); ok {
				in.Lines = append(in.Lines, l)
			}
		}
	}

	return in, nil
}

// attemptSession は、試行の開始と終了の記録から、照合の session を組みます。読めなければ errRecord です。
func attemptSession(a *attemptLog) (trailSession, error) {
	s := trailSession{Phase: phaseApply, Attempt: a.Start.Attempt, AccessKeyID: a.Start.AccessKeyID}
	var errs [3]error
	s.Start, errs[0] = time.Parse(time.RFC3339Nano, a.Start.Started)
	s.CredentialExpiry, errs[1] = time.Parse(time.RFC3339Nano, a.Start.CredentialExpiry)
	if a.End != nil {
		s.End, errs[2] = time.Parse(time.RFC3339Nano, a.End.Ended)
	}
	if errs[0] != nil || errs[1] != nil || errs[2] != nil || s.AccessKeyID == "" {
		return trailSession{}, xerrors.Wrapf(errRecord, "試行 %d の時刻か access key を読めません", s.Attempt)
	}

	return s, nil
}

// lineReads は、試行の行 n の読み取りの許しです。送らなかったと記録した読み取りには許しを置かない。
func lineReads(a *attemptLog, n int) []allowedRead {
	var reads []allowedRead
	for _, r := range a.Reads[n] {
		rr, hasResult := a.ReadResults[n]
		if hasResult && rr.NotSent != "" {
			continue
		}
		reads = append(reads, allowedRead{Attempt: a.Start.Attempt, Argv: r.Argv, RequestID: rr.RequestID})
	}

	return reads
}

// lineSent は、試行の行 n を送った行として返します。意図の無い行と、送らなかったと記録した行は偽です。
func lineSent(a *attemptLog, n int) (sentLine, bool) {
	intent, ok := a.Intents[n]
	if !ok {
		return sentLine{}, false
	}
	r, hasResult := a.Results[n]
	if hasResult && r.NotSent != "" {
		return sentLine{}, false
	}
	l := sentLine{Attempt: a.Start.Attempt, Line: n, Argv: intent.Argv}
	if hasResult {
		l.RequestIDs, l.Requests = r.RequestIDs, r.Requests
	}

	return l, true
}

// pacer は、1つのリージョンの LookupEvents の呼び出しの間隔を、session と頁をまたいで lookupInterval 以上に保ちます。
type pacer struct {
	last time.Time
}

func (p *pacer) wait(ctx context.Context, d deps) error {
	if !p.last.IsZero() {
		if w := lookupInterval - d.now().Sub(p.last); w > 0 {
			if err := d.sleep(ctx, w); err != nil {
				return xerrors.Wrap(errTrail, "LookupEvents の間を待てません")
			}
		}
	}
	p.last = d.now()

	return nil
}

func lookupEvents(ctx context.Context, d deps, api trailAPI, p *pacer, accessKeyID string, start, end time.Time) ([]cttypes.Event, error) {
	in := &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{AttributeKey: cttypes.LookupAttributeKeyAccessKeyId, AttributeValue: aws.String(accessKeyID)}},
		StartTime:        aws.Time(start), EndTime: aws.Time(end),
	}
	var events []cttypes.Event
	seen := map[string]bool{}
	for n := 1; ; n++ {
		if n > maxPages {
			return nil, xerrors.Wrapf(errTrail, "%d 頁で尽きません", maxPages)
		}
		if err := p.wait(ctx, d); err != nil {
			return nil, err
		}
		out, err := api.LookupEvents(ctx, in)
		if err != nil {
			return nil, awsError(errTrail, "CloudTrail", "LookupEvents", err)
		}
		events = append(events, out.Events...)
		next := aws.ToString(out.NextToken)
		if next == "" {
			return events, nil
		}
		if seen[next] {
			return nil, xerrors.Wrap(errTrail, "続きの token が繰り返されました")
		}
		seen[next] = true
		in.NextToken = aws.String(next)
	}
}

// cloudTrailRecord は、CloudTrailEvent の JSON の、照合に要る部分です。
type cloudTrailRecord struct {
	EventID      string `json:"eventID"`
	EventSource  string `json:"eventSource"`
	EventName    string `json:"eventName"`
	AWSRegion    string `json:"awsRegion"`
	RequestID    string `json:"requestID"`
	UserIdentity struct {
		AccessKeyID string `json:"accessKeyId"`
		InvokedBy   string `json:"invokedBy"`
	} `json:"userIdentity"`
	Resources         []ctResource   `json:"resources"`
	RequestParameters map[string]any `json:"requestParameters"`
}

type ctResource struct {
	ARN string `json:"ARN"`
}

// trailEventOf は、リージョン region の LookupEvents の event を照合の形にします。eventSource・eventName と
// requestParameters から、型付きの操作を経て argv を組む（組めなければ空）。keep を偽にして除くのは、S3 が照らしている
// 実行の記録の Put と Get に伴って呼んだ、証跡の鍵の GenerateDataKey と Decrypt（ledgerOwn）のうち、budget の上限の
// 内のものだけで、ほかの KMS の event は照らす。EventID か時刻の無い event、CloudTrailEvent を読めないか、その eventID
// が EventID と、access key の ID が外側の値と、awsRegion が引いたリージョンと違う event は errTrail です。
func trailEventOf(e cttypes.Event, region string, scope ledgerScope, budget ledgerBudget) (trailEvent, bool, error) {
	if aws.ToString(e.EventId) == "" || e.EventTime == nil {
		return trailEvent{}, false, xerrors.Wrap(errTrail, "EventID か時刻の無い event があります")
	}
	ev := trailEvent{EventID: aws.ToString(e.EventId), Time: *e.EventTime, AccessKeyID: aws.ToString(e.AccessKeyId), Region: region}
	var rec cloudTrailRecord
	if err := json.Unmarshal([]byte(aws.ToString(e.CloudTrailEvent)), &rec); err != nil || rec.EventID != ev.EventID {
		return trailEvent{}, false, xerrors.Wrap(errTrail, "event の本体を読めないか、EventID が食い違います")
	}
	if rec.AWSRegion != "" && rec.AWSRegion != region {
		return trailEvent{}, false, xerrors.Wrap(errTrail, "event のリージョンが引いたリージョンと食い違います")
	}
	switch body := rec.UserIdentity.AccessKeyID; {
	case body != "" && ev.AccessKeyID != "" && body != ev.AccessKeyID:
		return trailEvent{}, false, xerrors.Wrap(errTrail, "event の access key の ID が外側と本体で食い違います")
	case ev.AccessKeyID == "":
		ev.AccessKeyID = body
	}
	if ev.AccessKeyID == "" {
		return trailEvent{}, false, xerrors.Wrap(errTrail, "event に access key の ID がありません")
	}
	ev.RequestID = rec.RequestID

	if object, own := ledgerOwn(rec, scope); own && budget.take(ledgerUse{AccessKeyID: ev.AccessKeyID, EventName: rec.EventName, Object: object}, ev.EventID) {
		return trailEvent{}, false, nil
	}
	ev.Argv = argvOfEvent(rec.EventSource, rec.EventName, rec.RequestParameters)

	return ev, true, nil
}

// ledgerOwn は、event が、S3 が照らしている実行の記録の Put と Get に伴って呼んだ、証跡の鍵の GenerateDataKey か
// `Decrypt`（invokedBy が S3、鍵が scope の鍵、暗号化コンテキストの object がこの実行の記録の接頭辞の下か manifest）
// かと、その object の ARN を返します。
func ledgerOwn(rec cloudTrailRecord, scope ledgerScope) (string, bool) {
	if rec.EventSource != "kms.amazonaws.com" || (rec.EventName != "GenerateDataKey" && rec.EventName != "Decrypt") ||
		rec.UserIdentity.InvokedBy != "s3.amazonaws.com" {
		return "", false
	}
	keyID, _ := rec.RequestParameters["keyId"].(string)
	ec, _ := rec.RequestParameters["encryptionContext"].(map[string]any)
	arn, _ := ec["aws:s3:arn"].(string)

	return arn, (keyID == scope.KeyARN || slices.Contains(rec.Resources, ctResource{ARN: scope.KeyARN})) &&
		(strings.HasPrefix(arn, scope.Prefix) || (scope.Manifest != "" && arn == scope.Manifest))
}

type ledgerUse struct {
	AccessKeyID string
	EventName   string
	Object      string
}

// ledgerBudget は、単位ごとに照合から除いた event の EventID です。機構は1つの session で1つの記録の object を高々1回
// 書き（If-None-Match。GenerateDataKey）、高々1回読む（Decrypt）ので、単位ごとに1件だけを除き、2件目からは照らす
// （argv を組めないので承認行の無い要求になる）。同じ EventID は同じ1件に数える。
type ledgerBudget map[ledgerUse]string

// take は、単位 u の event eventID を除いてよいかを返します。単位の最初の event と、それと同じ EventID の event だけが真です。
// nil の budget（窓の外の event）は何も除かない。
func (b ledgerBudget) take(u ledgerUse, eventID string) bool {
	if b == nil {
		return false
	}
	if id, ok := b[u]; ok {
		return id == eventID
	}
	b[u] = eventID

	return true
}

// 未知の引数を落として argv を組むと、承認行と異なる要求が一致して見える。
func argvOfEvent(source, name string, params map[string]any) []string {
	service, ok := trailServices[source]
	if !ok || name == "" {
		return nil
	}
	operationName := kebabName(name)
	spec, ok := opCatalog[[2]string{service, operationName}]
	if !ok {
		return nil
	}
	args, ok := argsOfParams(spec, params)
	if !ok {
		return nil
	}
	argv, err := generateArgv(operation{Service: service, Operation: operationName, Args: args})
	if err != nil {
		return nil
	}

	return argv
}

// kebabName は、API の操作の名前（ScheduleKeyDeletion）を CLI の操作の名前（schedule-key-deletion）にします。
func kebabName(name string) string {
	var kebab strings.Builder
	for i, r := range name {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				kebab.WriteByte('-')
			}
			r += 'a' - 'A'
		}
		kebab.WriteRune(r)
	}

	return kebab.String()
}

// argsOfParams は、requestParameters を、操作の宣言の引数にします。宣言に無い引数と、宣言の型（文字列か整数）でない値を
// 持てば偽です。
func argsOfParams(spec opSpec, params map[string]any) (map[string]any, bool) {
	args := map[string]any{}
	for key, v := range params {
		k := slices.IndexFunc(spec.params, func(p paramSpec) bool { return lowerCamel(p.name) == key })
		if k < 0 {
			return nil, false
		}
		switch x := v.(type) {
		case string:
			if spec.params[k].kind != paramString {
				return nil, false
			}
			args[spec.params[k].name] = x
		case float64:
			if spec.params[k].kind != paramInt || x != math.Trunc(x) || math.Abs(x) >= 1<<53 {
				return nil, false
			}
			args[spec.params[k].name] = int64(x)
		default:
			return nil, false
		}
	}

	return args, true
}

// lowerCamel は、CLI の option の名前（pending-window-in-days）を、CloudTrail の requestParameters の鍵
// （pendingWindowInDays）にします。
func lowerCamel(name string) string {
	c := camelName(name)
	if c == "" {
		return ""
	}

	return strings.ToLower(c[:1]) + c[1:]
}
