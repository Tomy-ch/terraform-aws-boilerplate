package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// attemptKey は、実行 ID の下の試行の記録の key の形です（recordKey が組む形）。
var attemptKey = regexp.MustCompile(`^attempt-([1-9][0-9]{0,5})/(?:(start|end|approval)\.json|line-([1-9][0-9]{0,5})/(intent|result|resolution|read-[1-9][0-9]{0,3}(?:\.result)?)\.json)$`)

// attemptLog は、1つの試行の記録です。
// ApprovalDigest は、承認の記録の本体の digest です。Reads は、行ごとの読み取りの記録を番号の順に持つ。
type attemptLog struct {
	Start          attemptStartRecord
	End            *attemptEndRecord
	Approval       *approvalRecord
	ApprovalDigest string
	Intents        map[int]intentRecord
	Results        map[int]resultRecord
	Resolutions    map[int]resolutionRecord
	Reads          map[int][]readRecord
	ReadResults    map[int]readResultRecord
}

// readHistory は、実行 ID の下の試行の記録をすべて読み、試行の番号の順に返します。知らない形の key、開始の記録の無い
// 試行、試行と行の番号が key と合わない記録、意図の無い結果は errRecord です。
func readHistory(ctx context.Context, l ledger, env, executionID string) ([]attemptLog, error) {
	prefix, err := executionPrefix(env, executionID)
	if err != nil {
		return nil, err
	}
	vs, err := l.versions(ctx, prefix+"attempt-")
	if err != nil {
		return nil, err
	}
	logs, err := loadAttempts(ctx, l, prefix, vs)
	if err != nil {
		return nil, err
	}
	out, err := orderAttempts(logs)
	if err != nil {
		return nil, err
	}
	if err := checkResolutionLinks(out); err != nil {
		return nil, err
	}

	return out, nil
}

// loadAttempts は、試行の記録の key と版 ID の組 vs を、key の順に読み、試行の番号ごとの記録にします。prefix は実行 ID の
// 下の接頭辞です。
func loadAttempts(ctx context.Context, l ledger, prefix string, vs map[string]string) (map[int]*attemptLog, error) {
	logs := map[int]*attemptLog{}
	for _, key := range slices.Sorted(maps.Keys(vs)) {
		m := attemptKey.FindStringSubmatch(key[len(prefix):])
		if m == nil {
			return nil, xerrors.Wrapf(errRecord, "%s: 知らない形の記録です", key)
		}
		k, _ := strconv.Atoi(m[1])
		line, _ := strconv.Atoi(m[3])
		body, err := l.get(ctx, key, vs[key])
		if err != nil {
			return nil, err
		}
		if logs[k] == nil {
			logs[k] = newAttemptLog()
		}
		if err := logs[k].add(m[2]+m[4], k, line, body); err != nil {
			return nil, xerrors.Wrapf(err, "%s", key)
		}
	}

	return logs, nil
}

// orderAttempts は、試行の記録を番号の順に並べます。番号が 1 から続かないか開始の記録の無い試行と、意図の無い結果は
// errRecord です。
func orderAttempts(logs map[int]*attemptLog) ([]attemptLog, error) {
	out := make([]attemptLog, 0, len(logs))
	for k := 1; len(out) < len(logs); k++ {
		a, ok := logs[k]
		if !ok || a.Start.Attempt != k {
			return nil, xerrors.Wrapf(errRecord, "試行 %d の開始の記録がありません", k)
		}
		for n := range a.Results {
			if _, ok := a.Intents[n]; !ok {
				return nil, xerrors.Wrapf(errRecord, "試行 %d の行 %d は意図の無い結果です", k, n)
			}
		}
		out = append(out, *a)
	}

	return out, nil
}

// checkResolutionLinks は、各解決が、前の試行の、結果の無い意図を名指し、同じ試行の意図を持たないことを確かめます。
func checkResolutionLinks(out []attemptLog) error {
	for _, a := range out {
		for n, r := range a.Resolutions {
			if r.IntentAttempt < 1 || r.IntentAttempt >= a.Start.Attempt {
				return xerrors.Wrapf(errRecord, "試行 %d の行 %d の解決が、前の試行の意図を名指しません", a.Start.Attempt, n)
			}
			orig := out[r.IntentAttempt-1]
			_, hasIntent := orig.Intents[n]
			_, hasResult := orig.Results[n]
			_, sameAttempt := a.Intents[n]
			if !hasIntent || hasResult || sameAttempt {
				return xerrors.Wrapf(errRecord, "試行 %d の行 %d の解決が、結果の無い前の意図に結び付きません", a.Start.Attempt, n)
			}
		}
	}

	return nil
}

func newAttemptLog() *attemptLog {
	return &attemptLog{
		Intents: map[int]intentRecord{}, Results: map[int]resultRecord{},
		Resolutions: map[int]resolutionRecord{}, Reads: map[int][]readRecord{}, ReadResults: map[int]readResultRecord{},
	}
}

// add は、試行 k の記録1つ（kind は start・end・approval・intent・result・resolution・read-<i>）を読み、key と中身の
// 試行と行（と読み取りの番号）が合うことを確かめて足します。読み取りの記録は番号の順に足す（呼び手が key の順に渡す）。
func (a *attemptLog) add(kind string, k, line int, body []byte) error {
	if idx, ok := strings.CutPrefix(kind, "read-"); ok {
		return a.addRead(idx, k, line, body)
	}
	gotAttempt, gotLine, err := a.decode(kind, k, line, body)
	if err != nil {
		return err
	}
	if gotAttempt != k || gotLine != line {
		return xerrors.Wrapf(errRecord, "中身の試行 %d・行 %d が key の試行 %d・行 %d と合いません", gotAttempt, gotLine, k, line)
	}

	return nil
}

// addRead は、読み取りの記録（idx は `<i>` か `<i>.result`）を読み、番号・試行・行が key と合うことを確かめて足します。
func (a *attemptLog) addRead(idx string, k, line int, body []byte) error {
	if i, ok := strings.CutSuffix(idx, ".result"); ok {
		var r readResultRecord
		if err := strictJSON(body, &r); err != nil {
			return err
		}
		if strconv.Itoa(r.Index) != i {
			return xerrors.Wrap(errRecord, "読み取りの結果の記録の番号が key と合いません")
		}
		if r.Attempt != k || r.Line != line {
			return xerrors.Wrap(errRecord, "読み取りの結果の記録の試行か行が key と合いません")
		}
		a.ReadResults[line] = r

		return nil
	}
	var r readRecord
	if err := strictJSON(body, &r); err != nil {
		return err
	}
	if strconv.Itoa(r.Index) != idx {
		return xerrors.Wrap(errRecord, "読み取りの記録の番号が key と合いません")
	}
	if r.Attempt != k || r.Line != line {
		return xerrors.Wrapf(errRecord, "中身の試行 %d・行 %d が key の試行 %d・行 %d と合いません", r.Attempt, r.Line, k, line)
	}
	a.Reads[line] = append(a.Reads[line], r)

	return nil
}

// decode は、試行 k の行 line の、種類 kind の記録を読んで足し、中身の試行と行の番号を返します。
func (a *attemptLog) decode(kind string, k, line int, body []byte) (int, int, error) {
	switch kind {
	case "approval":
		var r approvalRecord
		if err := strictJSON(body, &r); err != nil {
			return 0, 0, err
		}
		a.Approval, a.ApprovalDigest = &r, digestOf(body)

		return k, 0, nil
	case "start":
		var r attemptStartRecord
		if err := strictJSON(body, &r); err != nil {
			return 0, 0, err
		}
		a.Start = r

		return r.Attempt, 0, nil
	case "end":
		var r attemptEndRecord
		if err := strictJSON(body, &r); err != nil {
			return 0, 0, err
		}
		a.End = &r

		return r.Attempt, 0, nil
	}

	return a.decodeLine(kind, line, body)
}

// decodeLine は、行 line の意図・結果・解決の記録を読んで足し、中身の試行と行の番号を返します。読めなければ足さない。
func (a *attemptLog) decodeLine(kind string, line int, body []byte) (int, int, error) {
	switch kind {
	case "intent":
		var r intentRecord
		if err := strictJSON(body, &r); err != nil {
			return 0, 0, err
		}
		a.Intents[line] = r

		return r.Attempt, r.Line, nil
	case "result":
		var r resultRecord
		if err := strictJSON(body, &r); err != nil {
			return 0, 0, err
		}
		a.Results[line] = r

		return r.Attempt, r.Line, nil
	}
	var r resolutionRecord
	if err := strictJSON(body, &r); err != nil {
		return 0, 0, err
	}
	a.Resolutions[line] = r

	return r.Attempt, r.Line, nil
}

func strictJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return xerrors.Wrapf(errRecord, "読めません: %v", err)
	}
	if _, err := dec.Token(); !xerrors.Is(err, io.EOF) {
		return xerrors.Wrap(errRecord, "値の後に余分な内容があります")
	}

	return nil
}

// validateHistory は、試行の記録を、manifest（digest と版 ID）と、記録の必須の値・時刻・状態の遷移に照らします
// （ADR-0606 決定14）。apply は試行の番号を取る前に、verify は照らし合わせの前に呼ぶ。deployRef は、デプロイブランチの
// merge を承認とする env の、呼び手が宣言から引いたデプロイブランチの完全な ref で、その形の承認の記録の ref はこれに
// ちょうど一致しなければならない（ほかの env では空）。違えば errRecord か errMismatch か errNotApproved です。
//
// 状態の遷移（apply の行の順と同じ）：試行は、前の試行で済んでいない行を行の順に処理し、済まなかった行（AWS のエラー・
// 送らなかった・結果の無い意図・意図も解決も無い読み取り）か、記録の無い行の後の行の記録を持たない。行は、結果か解決を
// 得た後にどの記録も持たない。AWS のエラーか送らなかった結果の後の試行は、どの行の記録も持たない。解決は、前の試行の
// 結果の無い意図を名指し、同じ試行の、応答を得た事後の読み取りを持ち、その観測が操作の達成の条件（writeGuard.done）を
// 意図の送った時刻の窓で満たす。読み取りは1行に1回（番号 1）で、その結果の記録は読み取りの意図を持つ。意図・結果・
// 解決・読み取りを持つ試行は、開始の記録が digest を名指す承認の記録を持つ。
func validateHistory(hist []attemptLog, m manifest, digest, version, env, deployRef string) error {
	done, ended := map[int]bool{}, false
	for i := range hist {
		a := &hist[i]
		if err := validateAttempt(hist[:i], a, m, digest, version, env, deployRef, done, ended); err != nil {
			return err
		}
		for _, r := range a.Results {
			ended = ended || r.ErrorCode != "" || r.NotSent != ""
		}
		for n := range a.Results {
			done[n] = true
		}
		for n := range a.Resolutions {
			done[n] = true
		}
	}

	return nil
}

func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)

	return t, err == nil
}

// attemptWindow は、試行の窓（開始から、終了か資格情報の失効まで）です。読めなければ ok が偽です。
func attemptWindow(a *attemptLog) (from, to time.Time, ok bool) {
	started, ok1 := parseTime(a.Start.Started)
	expiry, ok2 := parseTime(a.Start.CredentialExpiry)
	if !ok1 || !ok2 || !expiry.After(started) {
		return time.Time{}, time.Time{}, false
	}
	to = expiry
	if a.End != nil {
		endAt, ok := parseTime(a.End.Ended)
		if !ok || endAt.Before(started) || endAt.After(expiry) {
			return time.Time{}, time.Time{}, false
		}
		to = endAt
	}

	return started, to, true
}

func validateAttempt(prior []attemptLog, a *attemptLog, m manifest, digest, version, env, deployRef string, done map[int]bool, ended bool) error {
	k := a.Start.Attempt
	within, err := checkAttemptHead(a, digest)
	if err != nil {
		return err
	}
	if err := checkLineRange(a, len(m.Lines)); err != nil {
		return err
	}
	active := len(a.Intents)+len(a.Results)+len(a.Resolutions)+len(a.Reads)+len(a.ReadResults) > 0
	if a.Approval != nil || active {
		if err := checkAttemptApproval(a, m, digest, version, env, deployRef); err != nil {
			return err
		}
	}
	if active && ended {
		return xerrors.Wrapf(errRecord, "試行 %d は、前の試行で終わった manifest の行を処理しています", k)
	}

	stopped := false
	for n := 1; n <= len(m.Lines); n++ {
		r := a.lineRecords(n)
		switch {
		case done[n] && r.active():
			return xerrors.Wrapf(errRecord, "試行 %d の行 %d は、前の試行で済んだ行の記録を持ちます", k, n)
		case done[n]:
			continue
		case !r.active():
			stopped = true

			continue
		case stopped:
			return xerrors.Wrapf(errRecord, "試行 %d の行 %d の記録が、済まなかった前の行の後にあります", k, n)
		}
		if err := checkLineRecords(prior, m.Lines[n-1], k, n, r, within); err != nil {
			return err
		}
		stopped = !r.completed()
	}

	return nil
}

// checkAttemptHead は、試行の開始と終了の記録の必須の値と、manifest の digest を確かめ、時刻が試行の窓の中かを返す関数を
// 返します。
func checkAttemptHead(a *attemptLog, digest string) (func(string) bool, error) {
	k := a.Start.Attempt
	started, last, ok := attemptWindow(a)
	switch {
	case !ok || a.Start.SessionARN == "" || a.Start.AccessKeyID == "" ||
		!runIDPattern.MatchString(a.Start.RunID) || !digestPattern.MatchString(a.Start.ApprovalDigest):
		return nil, xerrors.Wrapf(errRecord, "試行 %d の開始か終了の記録の値が欠けるか誤っています", k)
	case a.Start.ManifestDigest != digest:
		return nil, xerrors.Wrapf(errMismatch, "試行 %d の開始の記録が別の manifest を名指します", k)
	}

	return func(s string) bool {
		t, ok := parseTime(s)

		return ok && !t.Before(started) && !t.After(last)
	}, nil
}

// checkLineRange は、試行の記録が名指す行が 1 から lines までにあることを確かめます。
func checkLineRange(a *attemptLog, lines int) error {
	for _, ns := range []map[int]bool{keysOf(a.Intents), keysOf(a.Results), keysOf(a.Resolutions), keysOf(a.Reads), keysOf(a.ReadResults)} {
		for n := range ns {
			if n < 1 || n > lines {
				return xerrors.Wrapf(errMismatch, "試行 %d の記録が manifest に無い行 %d を名指します", a.Start.Attempt, n)
			}
		}
	}

	return nil
}

// checkAttemptApproval は、試行が、開始の記録の名指す、この manifest の承認の記録を、試行の run で持つことを確かめます。
// 記録の根拠の種類は env の形（approvalBasis）に限るが、根拠の種類を持たない旧い形の記録は、承認者と approve の
// 行の再確認の検査で受ける。
func checkAttemptApproval(a *attemptLog, m manifest, digest, version, env, deployRef string) error {
	k := a.Start.Attempt
	if a.Approval == nil || a.ApprovalDigest != a.Start.ApprovalDigest {
		return xerrors.Wrapf(errNotApproved, "試行 %d の承認の記録が無いか、開始の記録が名指すものと違います", k)
	}
	if b := a.Approval.Basis; b != "" && b != approvalBasis(env) {
		return xerrors.Wrapf(errNotApproved, "試行 %d の承認の記録の根拠の種類 %q が env %s の形ではありません", k, b, env)
	}
	if err := checkApprovalValues(*a.Approval, m, digest, version, env, deployRef); err != nil {
		return xerrors.Wrapf(err, "試行 %d", k)
	}
	if a.Approval.RunID != a.Start.RunID {
		return xerrors.Wrapf(errNotApproved, "試行 %d の承認の記録の run が試行の run と違います", k)
	}

	return nil
}

// lineRecords は、1つの試行の1行の記録です。
type lineRecords struct {
	intent    intentRecord
	hasIntent bool
	res       resultRecord
	hasRes    bool
	rsl       resolutionRecord
	hasRsl    bool
	reads     []readRecord
	rr        readResultRecord
	hasRR     bool
}

// lineRecords は、試行の行 n の記録を集めます。
func (a *attemptLog) lineRecords(n int) lineRecords {
	var r lineRecords
	r.intent, r.hasIntent = a.Intents[n]
	r.res, r.hasRes = a.Results[n]
	r.rsl, r.hasRsl = a.Resolutions[n]
	r.rr, r.hasRR = a.ReadResults[n]
	r.reads = a.Reads[n]

	return r
}

// active は、行に記録が1つでも在るかを返します。
func (r lineRecords) active() bool {
	return r.hasIntent || r.hasRes || r.hasRsl || len(r.reads) > 0 || r.hasRR
}

// completed は、行がこの試行で済んだか（成功の結果か解決を持つ）を返します。
func (r lineRecords) completed() bool {
	return (r.hasRes && r.res.ErrorCode == "" && r.res.NotSent == "") || r.hasRsl
}

// checkLineRecords は、1行の記録を、読み取り・読み取りの結果・意図・結果・解決の形と、それらの間の対応に照らします。
func checkLineRecords(prior []attemptLog, l manifestLine, k, n int, r lineRecords, within func(string) bool) error {
	switch {
	case !validReads(l, r.reads, within):
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の読み取りの記録が番号・argv・窓と合いません", k, n)
	case r.hasRR && !validReadResult(r, within):
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の読み取りの結果の記録が欠けるか誤っています", k, n)
	case r.hasIntent && (!slices.Equal(r.intent.Argv, l.Argv) || !within(r.intent.Written)):
		return xerrors.Wrapf(errMismatch, "試行 %d の行 %d の意図が manifest の行か試行の窓と合いません", k, n)
	case r.hasIntent && !resendsToken(prior, l, n) && !r.answeredRead():
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の書き込みの意図の前に、応答を得た前提の読み取りがありません", k, n)
	case r.hasIntent && !resendsToken(prior, l, n) && !r.readsBeforeIntent():
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の前提の読み取り・その結果・書き込みの意図の時刻が順に並びません", k, n)
	case r.hasRes && !r.hasIntent:
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d は意図の無い結果です", k, n)
	case r.hasRsl && (r.hasIntent || !validResolution(prior, r.rsl, l, n, r.reads, r.rr, r.hasRR, within)):
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の解決が、事後の読み取りと達成の条件に合いません", k, n)
	case r.hasRes && !validResult(r.res, within):
		return xerrors.Wrapf(errRecord, "試行 %d の行 %d の結果の値が欠けるか誤っています", k, n)
	}

	return nil
}

func (r lineRecords) answeredRead() bool {
	return len(r.reads) == 1 && r.hasRR && r.rr.RequestID != "" && r.rr.ErrorCode == ""
}

// readsBeforeIntent は、読み取りの意図・その結果・書き込みの意図の時刻が、この順（同じ時刻を含む）に並ぶかを返します。
// apply はこの順に記録する。読めない時刻は並ばないとする。
func (r lineRecords) readsBeforeIntent() bool {
	read, ok1 := parseTime(r.reads[0].Written)
	result, ok2 := parseTime(r.rr.Written)
	intent, ok3 := parseTime(r.intent.Written)

	return ok1 && ok2 && ok3 && !result.Before(read) && !intent.Before(result)
}

// validReads は、行の読み取りの記録が、高々1つで、番号 1 の、行の前提の argv の、試行の窓の中の記録かを返します。
func validReads(l manifestLine, reads []readRecord, within func(string) bool) bool {
	if len(reads) == 0 {
		return true
	}

	return len(reads) == 1 && reads[0].Index == 1 && len(l.Preconditions) == 1 &&
		slices.Equal(reads[0].Argv, l.Preconditions[0].Argv) && within(reads[0].Written)
}

// validReadResult は、読み取りの結果の記録が、読み取りの意図を持ち、要求 ID か送らなかった理由（expired か denied）の
// どちらか1つを持つ、試行の窓の中の記録かを返します。エラーの code は要求 ID と共にだけ持てる。
func validReadResult(r lineRecords, within func(string) bool) bool {
	if len(r.reads) != 1 || r.rr.Index != 1 || !within(r.rr.Written) || (r.rr.RequestID == "") == (r.rr.NotSent == "") ||
		(r.rr.ErrorCode != "" && r.rr.RequestID == "") {
		return false
	}

	return r.rr.NotSent == "" || r.rr.NotSent == "expired" || r.rr.NotSent == "denied"
}

// validResult は、結果の記録が、送った1要求の結果か、送らなかった理由を持つ0要求の結果で、試行の窓の中の記録かを返します。
func validResult(res resultRecord, within func(string) bool) bool {
	sent := res.NotSent == "" && res.Requests == 1 && len(res.RequestIDs) <= 1
	notSent := (res.NotSent == "expired" || res.NotSent == "denied") && res.Requests == 0 && res.ErrorCode == "" && len(res.RequestIDs) == 0

	return (sent || notSent) && within(res.Written)
}

// validResolution は、解決 rsl が、前の試行 prior の結果の無い意図を名指し、応答を得た事後の読み取りを持ち、その観測が
// 行 l の達成の条件を、意図の送った時刻の窓で満たすかを返します。
func validResolution(prior []attemptLog, rsl resolutionRecord, l manifestLine, n int, reads []readRecord, rr readResultRecord, hasRR bool, within func(string) bool) bool {
	if rsl.IntentAttempt < 1 || rsl.IntentAttempt > len(prior) || len(reads) != 1 || !hasRR || rr.RequestID == "" || rr.ErrorCode != "" || !within(rsl.Written) {
		return false
	}
	orig := &prior[rsl.IntentAttempt-1]
	intent, hasIntent := orig.Intents[n]
	_, hasResult := orig.Results[n]
	if !hasIntent || hasResult {
		return false
	}
	from, ok := parseTime(intent.Written)
	_, to, okWindow := attemptWindow(orig)
	observed, okObs := parseObservation(rsl.Observed)

	return ok && okWindow && okObs && lineAchieved(l, observed, from, to)
}

// resendsToken は、行 l が token の再開の型で、前の試行 prior に結果の無い意図を持つか（前提を読まずに同じ要求を送り
// 直す行か）を返します。
func resendsToken(prior []attemptLog, l manifestLine, n int) bool {
	if l.Resume != resumeToken {
		return false
	}
	for _, a := range prior {
		if _, ok := a.Intents[n]; ok {
			return true
		}
	}

	return false
}

func keysOf[V any](m map[int]V) map[int]bool {
	out := make(map[int]bool, len(m))
	for k := range m {
		out[k] = true
	}

	return out
}
