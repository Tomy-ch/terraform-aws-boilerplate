package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/ghactions"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	githubAPIHost = "api.github.com"
	githubTimeout = time.Minute
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// applyFlags は、apply の起動の値です。Digest と VersionID は plan が出した manifest の digest と版 ID、RunID は apply を
// 起動した run、ApproveRunID は approve の行の再確認を受けた run です。
type applyFlags struct {
	commonFlags
	ManifestKey  string
	Digest       string
	VersionID    string
	Repository   string
	RunID        string
	ApproveRunID string
}

// runApply は、承認した digest の manifest だけを実行します（ADR-0606 決定6・12・14）。書き込みの前に、manifest の
// digest・主体・account・partition・region・binary と制御ファイルの digest・行と制御ファイルの照合・承認の記録・
// 試行の扱いをすべて確かめ、1つでも違えば何も送らない。
func runApply(ctx context.Context, f applyFlags, workdir string, out io.Writer, d deps) error {
	if err := f.validate(); err != nil {
		return err
	}
	a, err := openApply(ctx, f, workdir, d)
	if err != nil {
		return err
	}
	k, hist, err := claimAttempt(ctx, f, d, a)
	if err != nil {
		return err
	}

	runErr := applyLines(ctx, d, a.svc, a.lg, a.ctl.rules, a.m, hist, k)
	endKey, err := recordKey(recordAttemptEnd, f.Env, f.ExecutionID, k, 0)
	if err == nil {
		err = a.lg.putJSON(ctx, endKey, attemptEndRecord{Attempt: k, Ended: d.now().UTC().Format(time.RFC3339Nano)})
	}
	if runErr != nil {
		return runErr
	}
	if err != nil {
		return err
	}

	return printSummaries(out, a.m.Lines)
}

// validate は、apply の起動の値の形を確かめます。
func (f applyFlags) validate() error {
	switch {
	case !validManifestKey(f.ManifestKey, f.Env, f.ExecutionID):
		return xerrors.Wrap(errUsage, "-manifest-key が、env と実行 ID の manifest の key の形ではありません")
	case !digestPattern.MatchString(f.Digest):
		return xerrors.Wrap(errUsage, "-digest は64桁の16進ではありません")
	case !validVersionID(f.VersionID):
		return xerrors.Wrap(errUsage, "-version-id の形が誤っています")
	case !repositoryPattern.MatchString(f.Repository):
		return xerrors.Wrap(errUsage, "-repository の形が誤っています")
	case !runIDPattern.MatchString(f.RunID):
		return xerrors.Wrap(errUsage, "-run-id の形が誤っています")
	case f.ApproveRunID != "" && !runIDPattern.MatchString(f.ApproveRunID):
		return xerrors.Wrap(errUsage, "-approve-run-id の形が誤っています")
	case f.ApproveRunID != "" && cientry.OpsMergeApproved(f.Env):
		// 黙って捨てると、渡した側は再確認を照らしたと読み違える。
		return xerrors.Wrap(errUsage, "-approve-run-id は、デプロイブランチの merge を承認とする env では受けません")
	}

	return nil
}

// applyContext は、apply が照らし終えた manifest と、それを実行する session の口です。deployRef は、デプロイブランチの
// merge を承認とする env の、宣言のデプロイブランチの完全な ref です（ほかの env では空）。
type applyContext struct {
	api       ghactions.API
	ctl       loadedControl
	s         session
	svc       services
	lg        ledger
	m         manifest
	deployRef string
}

// openApply は、role を引き受け、token の claim を照らし、版 ID で読んだ manifest を digest・実行の値・行と制御ファイル
// の照合に照らします。
func openApply(ctx context.Context, f applyFlags, workdir string, d deps) (applyContext, error) {
	var a applyContext
	var err error
	if a.api, err = githubAPI(d, f.Repository); err != nil {
		return applyContext{}, err
	}
	if a.ctl, err = loadControl(workdir, f.Control, d.now()); err != nil {
		return applyContext{}, err
	}
	if cientry.OpsMergeApproved(f.Env) {
		if a.deployRef, err = deployRef(workdir, f.Env); err != nil {
			return applyContext{}, err
		}
	}
	mechanism, err := d.selfDigest()
	if err != nil {
		return applyContext{}, xerrors.Wrapf(errRead, "機構の binary の digest を取れません: %v", err)
	}
	if a.s, err = assumeRole(ctx, d, f.Region, f.RoleARN, f.ExecutionID); err != nil {
		return applyContext{}, err
	}
	if err := checkClaims(a.s.Claims, f); err != nil {
		return applyContext{}, err
	}
	a.svc = d.services(f.Region, a.s)
	a.lg = ledger{api: a.svc.ledger, bucket: f.Bucket}
	body, err := a.lg.get(ctx, f.ManifestKey, f.VersionID)
	if err != nil {
		return applyContext{}, err
	}
	if digestOf(body) != f.Digest {
		return applyContext{}, xerrors.Wrap(errMismatch, "版 ID で読んだ manifest の digest が起動の入力と違います")
	}
	if a.m, err = loadManifest(body, f.ManifestKey, f.Env, f.ExecutionID); err != nil {
		return applyContext{}, err
	}
	if err := checkManifest(a.m, f, a.s, mechanism, a.ctl.digest, d.now()); err != nil {
		return applyContext{}, err
	}
	if err := checkLines(a.m, a.ctl.rules, f.Env, d.now()); err != nil {
		return applyContext{}, err
	}

	return a, nil
}

// claimAttempt は、承認を組み、試行の記録を照らしてから、次の試行の番号を `If-None-Match: *` の開始の記録で取り、
// 試行の承認の記録を置きます。番号と、それまでの記録を返す。
func claimAttempt(ctx context.Context, f applyFlags, d deps, a applyContext) (int, []attemptLog, error) {
	rec, err := buildApproval(a.api, a.m, f.Digest, f.VersionID, f.Env, f.Repository, f.RunID, f.ApproveRunID, a.s.Claims, a.deployRef)
	if err != nil {
		return 0, nil, err
	}
	if err := checkApproval(rec, a.m, f.Digest, f.VersionID, f.Env, a.deployRef); err != nil {
		return 0, nil, err
	}
	approvalBody, err := canonicalJSON(rec)
	if err != nil {
		return 0, nil, err
	}
	hist, err := readHistory(ctx, a.lg, f.Env, f.ExecutionID)
	if err != nil {
		return 0, nil, err
	}
	if err := validateHistory(hist, a.m, f.Digest, f.VersionID, f.Env, a.deployRef); err != nil {
		return 0, nil, err
	}
	k, err := nextAttempt(hist, d.now())
	if err != nil {
		return 0, nil, err
	}
	startKey, err := recordKey(recordAttemptStart, f.Env, f.ExecutionID, k, 0)
	if err != nil {
		return 0, nil, err
	}
	start := attemptStartRecord{
		Attempt: k, ManifestDigest: f.Digest, RunID: f.RunID, ApprovalDigest: digestOf(approvalBody), SessionARN: a.s.ARN, AccessKeyID: a.s.AccessKeyID,
		Started: a.s.Started.UTC().Format(time.RFC3339Nano), CredentialExpiry: a.s.Expires.UTC().Format(time.RFC3339Nano),
	}
	if err := a.lg.putJSON(ctx, startKey, start); err != nil {
		if xerrors.Is(err, errRecordExists) {
			return 0, nil, xerrors.Wrapf(errAttemptTaken, "試行 %d はほかの起動が取りました", k)
		}

		return 0, nil, err
	}
	approvalKey, err := recordKey(recordApproval, f.Env, f.ExecutionID, k, 0)
	if err != nil {
		return 0, nil, err
	}

	return k, hist, storeApproval(ctx, a.lg, approvalKey, approvalBody)
}

// checkClaims は、STS が受け付けた OIDC token の claim が、この起動の run と repository の、run の初回の試行のもので、
// environment の claim が `<env>-ops-apply` であることを確かめます。environment の claim の欠けは、承認者を持つ env でだけ
// 受ける（デプロイブランチの merge を承認とする env では、environment の claim が承認の根拠の1つになる）。違えば
// errNotApproved です。run の再実行は、承認の記録と試行の記録を前の試行と分けられないので受けない（ADR-0606 決定12）。
func checkClaims(c oidcClaims, f applyFlags) error {
	envOK := c.Environment == f.Env+"-ops-apply" || (c.Environment == "" && !cientry.OpsMergeApproved(f.Env))
	if c.RunID != f.RunID || c.Repository != f.Repository || !envOK {
		return xerrors.Wrap(errNotApproved, "引き受けた session の OIDC の claim が、起動の run・repository・environment と違います")
	}
	if c.RunAttempt != "1" {
		return xerrors.Wrap(errNotApproved, "apply の run の再実行は受けません。新しい dispatch で起動し直してください")
	}

	return nil
}

// deployRef は、workdir の分岐のパターンの宣言（branchdecl.File）から、env のデプロイブランチの完全な ref を引きます。
// 宣言を読めなければ errRead、env のデプロイブランチが無ければ errNotApproved です。
func deployRef(workdir, env string) (string, error) {
	b, err := branchdecl.Read(filepath.Join(workdir, branchdecl.File))
	if err != nil {
		return "", xerrors.Wrapf(errRead, "%s: %v", branchdecl.File, err)
	}
	d, ok := b.DeployForEnv(env)
	if !ok {
		return "", xerrors.Wrapf(errNotApproved, "%s に env %s のデプロイブランチがありません", branchdecl.File, env)
	}

	return "refs/heads/" + d.Branch, nil
}

// GitHub API の接続先を `https://api.github.com` に固定し、トークンを同じ origin の外へ送らない。
func githubAPI(d deps, repository string) (ghactions.API, error) {
	token := d.getenv("GITHUB_TOKEN")
	if token == "" {
		return ghactions.API{}, xerrors.Wrap(errUsage, "GITHUB_TOKEN がありません")
	}
	client := *d.http
	client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Host != githubAPIHost {
			return xerrors.Wrap(errGitHub, "GitHub の REST の origin の外へ redirect されました")
		}

		return nil
	}

	return ghactions.NewAPI(ghactions.HTTPGetter{Client: &client, Token: token, Deadline: d.now().Add(githubTimeout)}, "https://"+githubAPIHost, repository), nil
}

// checkManifest は、manifest が起動の値・資格情報の主体・機構の binary・制御ファイルと一致し、失効していないことを
// 確かめます。違えば errMismatch か errManifestExpired です。
func checkManifest(m manifest, f applyFlags, s session, mechanism, controlDigest string, now time.Time) error {
	for _, c := range []struct{ name, got, want string }{
		{"format", strconv.Itoa(m.Format), strconv.Itoa(manifestFormat)},
		{"実行 ID", m.ExecutionID, f.ExecutionID},
		{"env", m.Env, f.Env},
		{"リポジトリ", m.Repository, f.Repository},
		{"account", m.Account, s.Account},
		{"partition", m.Partition, s.Partition},
		{"region", m.Region, f.Region},
		{"期待する role", m.ExpectedRole, s.RoleARN},
		{"機構の binary の digest", m.MechanismDigest, mechanism},
		{"制御ファイルの path", m.ControlPath, f.Control},
		{"制御ファイルの digest", m.ControlDigest, controlDigest},
	} {
		if c.got != c.want {
			return xerrors.Wrapf(errMismatch, "manifest の%sが実行の値と違います", c.name)
		}
	}
	expires, err := time.Parse(time.RFC3339, m.Expires)
	if err != nil {
		return xerrors.Wrap(errManifest, "失効の時刻を読めません")
	}
	if !now.Before(expires) {
		return xerrors.Wrapf(errManifestExpired, "%s", m.Expires)
	}

	return nil
}

// checkLines は、manifest の各行を、型付きの操作から生成し直した argv と、planner の前提・再開の型・公開の要約と、
// 制御ファイルの phase: apply の照合（行は manifest と同じ action と rule、前提の読み直しは allow）に照らします。
// 違えば errMismatch か errDenied です（ADR-0606 決定6）。
func checkLines(m manifest, rules []compiledRule, env string, now time.Time) error {
	if len(m.Lines) == 0 {
		return xerrors.Wrap(errManifest, "行が0件です")
	}
	for i, l := range m.Lines {
		if l.N != i+1 {
			return atLine(i+1, xerrors.Wrap(errMismatch, "行の番号が飛びます"))
		}
		if err := checkLine(l, rules, env, now); err != nil {
			return atLine(l.N, err)
		}
	}

	return nil
}

// checkLine は、manifest の1行を、planner が組む形と、制御ファイルの phase: apply の照合に照らします。
func checkLine(l manifestLine, rules []compiledRule, env string, now time.Time) error {
	if l.Action == actionApprove && cientry.OpsMergeApproved(env) {
		return xerrors.Wrap(errMergeApprove, "manifest に approve の行があります")
	}
	op, err := parseLine(l.Argv)
	if err != nil {
		return xerrors.Wrap(errMismatch, "manifest の argv が型付きの書き込みの操作の形ではありません")
	}
	again, err := generateArgv(l.Op)
	if err != nil || !slices.Equal(again, l.Argv) {
		return xerrors.Wrap(errMismatch, "操作から生成し直した argv が manifest の argv と違います")
	}
	g := guards[[2]string{op.Service, op.Operation}]
	readArgv, err := generateArgv(g.read(op.Args))
	if err != nil || len(l.Preconditions) != 1 || !slices.Equal(readArgv, l.Preconditions[0].Argv) {
		return xerrors.Wrap(errMismatch, "前提が planner の組むものと違います")
	}
	if pre, err := generateArgv(l.Preconditions[0].Op); err != nil || !slices.Equal(pre, readArgv) {
		return xerrors.Wrap(errMismatch, "前提の操作から生成し直した argv が違います")
	}
	if l.Resume != opCatalog[[2]string{op.Service, op.Operation}].resume || l.PublicSummary != lineSummary(op) {
		return xerrors.Wrap(errMismatch, "再開の型か公開の要約が planner の組むものと違います")
	}
	if v, ok := op.Args["pending-window-in-days"]; ok {
		if _, err := argInt32(v); err != nil {
			return xerrors.Wrap(errMismatch, "待ちの日数が int32 の整数ではありません")
		}
	}

	d := decide(rules, l.Argv, phaseApply, env, now)
	if d.Action == actionDeny || d.Action != l.Action || d.Rule != l.Rule {
		return xerrors.Wrapf(errDenied, "制御ファイルの照合が manifest と違います（%s %s）", d.Action, d.Cause)
	}
	if rd := decide(rules, readArgv, phaseApply, env, now); rd.Action != actionAllow {
		return xerrors.Wrapf(errDenied, "前提の読み直し: phase: apply で許されません（%s）", rd.Cause)
	}

	return nil
}

// storeApproval は、試行の承認の記録を置きます。既に在れば、置かれた唯一の版が同じ字面であることを確かめ、違えば
// errNotApproved です。
func storeApproval(ctx context.Context, lg ledger, key string, body []byte) error {
	_, err := lg.putVerified(ctx, key, body)
	if !xerrors.Is(err, errRecordExists) {
		return err
	}
	existing, _, err := lg.only(ctx, key)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, body) {
		return xerrors.Wrap(errNotApproved, "置かれた承認の記録が、この試行の承認と違います")
	}

	return nil
}

// 終了を記録していない試行は、資格情報が失効するまで要求を送信できる。
func nextAttempt(hist []attemptLog, now time.Time) (int, error) {
	for _, a := range hist {
		if a.End != nil {
			continue
		}
		expiry, err := time.Parse(time.RFC3339Nano, a.Start.CredentialExpiry)
		if err != nil {
			return 0, xerrors.Wrapf(errRecord, "試行 %d の資格情報の失効の時刻を読めません", a.Start.Attempt)
		}
		if !now.After(expiry) {
			return 0, xerrors.Wrapf(errAttemptActive, "試行 %d は終了も失効もしていません（%s まで）", a.Start.Attempt, a.Start.CredentialExpiry)
		}
	}

	return len(hist) + 1, nil
}

// priorLine は、前の試行の記録から見た1行の扱いです。done は結果か解決の在る行、failed は AWS のエラーか送る直前の
// 照らし直しで終わった行、pending は結果も解決も無く意図だけが在る行の、最後の意図です。
type priorLine struct {
	done, failed bool
	pending      *intentRef
}

// intentRef は、意図だけが残った行の、その試行での送った時刻の窓です（意図を記録した時刻から、試行の終了か資格情報の
// 失効まで）。
type intentRef struct {
	attempt  int
	from, to time.Time
}

func lineHistory(hist []attemptLog, n int) (priorLine, error) {
	var p priorLine
	var last *attemptLog
	for i := range hist {
		a := &hist[i]
		if r, ok := a.Results[n]; ok {
			p.done = true
			p.failed = p.failed || r.ErrorCode != "" || r.NotSent != ""
		}
		if _, ok := a.Resolutions[n]; ok {
			p.done = true
		}
		if _, ok := a.Intents[n]; ok {
			last = a
		}
	}
	if p.done || last == nil {
		return p, nil
	}

	from, err := time.Parse(time.RFC3339Nano, last.Intents[n].Written)
	if err != nil {
		return p, xerrors.Wrapf(errRecord, "試行 %d の行 %d の意図の時刻を読めません", last.Start.Attempt, n)
	}
	to, err := time.Parse(time.RFC3339Nano, last.Start.CredentialExpiry)
	if last.End != nil {
		to, err = time.Parse(time.RFC3339Nano, last.End.Ended)
	}
	if err != nil {
		return p, xerrors.Wrapf(errRecord, "試行 %d の終わりの時刻を読めません", last.Start.Attempt)
	}
	p.pending = &intentRef{attempt: last.Start.Attempt, from: from, to: to}

	return p, nil
}

// applyLines は、試行 k で各行を、意図の記録・AWS への送信・結果の記録の順に実行します（ADR-0606 決定14）。前の試行で
// 結果か解決の在る行を飛ばし、意図だけの行を再開の型で扱う。manifest の失効と制御ファイルの phase: apply の照合は、
// 各読み取りの直前と、意図を記録した後の送信の直前に、その時刻で照らし直す（決定6）。
//
// 止まる場合：前の試行の AWS のエラーか送らなかった行（errManifestEnded）、再開の型が送り直さない行（errReplan）、失効
// （errManifestExpired）、ルールの変化（errDenied）、前提の変化（errPrecondition）、意図を記録できない（送らない）、
// 応答から結果を決められないか結果の記録を失った（errResultUnknown）、AWS のエラー（結果を記録して errAWS）。
func applyLines(ctx context.Context, d deps, svc services, lg ledger, rules []compiledRule, m manifest, hist []attemptLog, k int) error {
	fresh, err := freshness(d, rules, m)
	if err != nil {
		return err
	}
	for _, l := range m.Lines {
		if err := applyLine(ctx, d, svc, lg, m, l, hist, k, fresh); err != nil {
			return atLine(l.N, err)
		}
	}

	return nil
}

// freshness は、いまの時刻で、manifest が失効しておらず、argv が phase: apply で action（と rule が空でなければ rule）に
// 当たることを確かめる関数を返します。manifest の失効の時刻を読めなければ errManifest です。
func freshness(d deps, rules []compiledRule, m manifest) (func([]string, string, string) error, error) {
	expires, err := time.Parse(time.RFC3339, m.Expires)
	if err != nil {
		return nil, xerrors.Wrap(errManifest, "失効の時刻を読めません")
	}

	return func(argv []string, action, rule string) error {
		now := d.now()
		if !now.Before(expires) {
			return xerrors.Wrap(errManifestExpired, "manifest の失効の時刻を過ぎました")
		}
		if dd := decide(rules, argv, phaseApply, m.Env, now); dd.Action != action || (rule != "" && dd.Rule != rule) {
			return xerrors.Wrap(errDenied, "制御ファイルの照合が manifest と違います")
		}

		return nil
	}, nil
}

// applyLine は、試行 k で1行を扱います。前の試行で済んだ行は飛ばし、意図だけの行は再開の型で扱い、ほかの行は前提を
// 読み直してから送る。token の行は、承認の時に固定した同じ要求を送り直す（前の送信で前提は変わりうるので読み直さない）。
func applyLine(ctx context.Context, d deps, svc services, lg ledger, m manifest, l manifestLine, hist []attemptLog, k int, fresh func([]string, string, string) error) error {
	p, err := lineHistory(hist, l.N)
	if err != nil {
		return err
	}
	switch {
	case p.failed:
		return xerrors.Wrap(errManifestEnded, "前の試行で AWS がエラーを返したか、送らずに終えました")
	case p.done:
		return nil
	case p.pending != nil && l.Resume == resumePostcondition:
		return resolveLine(ctx, d, svc, lg, m, l, k, p.pending, fresh)
	case p.pending != nil && l.Resume != resumeToken:
		return xerrors.Wrap(errReplan, "前の試行の結果が不明で、再開の型は送り直しません")
	}

	if err := fresh(l.Argv, l.Action, l.Rule); err != nil {
		return err
	}
	if p.pending == nil {
		if err := recheckPreconditions(ctx, d, svc, lg, m, l, k, fresh); err != nil {
			return err
		}
	}

	return sendLine(ctx, d, svc, lg, m, l, k, func() error { return fresh(l.Argv, l.Action, l.Rule) })
}

// recheckPreconditions は、書き込みの直前に、行の前提を照らし直してから読み直し、plan の時点の観測と違えば
// errPrecondition です。
func recheckPreconditions(ctx context.Context, d deps, svc services, lg ledger, m manifest, l manifestLine, k int, fresh func([]string, string, string) error) error {
	for _, pre := range l.Preconditions {
		if err := fresh(pre.Argv, actionAllow, ""); err != nil {
			return err
		}
		observed, err := observeRecorded(ctx, d, svc, lg, m, k, l.N, pre, fresh)
		if err != nil {
			return err
		}
		if observed.String() != pre.Expect {
			return xerrors.Wrap(errPrecondition, "前提が plan の時点から変わりました")
		}
	}

	return nil
}

// resolveLine は、前の試行で意図だけが残った postcondition の行を、事後の読み取りで確かめます。承認した効果を達成した
// と決められれば、送り直さずに解決を記録し、決められなければ errReplan です。
func resolveLine(ctx context.Context, d deps, svc services, lg ledger, m manifest, l manifestLine, k int, pending *intentRef, fresh func([]string, string, string) error) error {
	read := l.Preconditions[0]
	if err := fresh(read.Argv, actionAllow, ""); err != nil {
		return err
	}
	observed, err := observeRecorded(ctx, d, svc, lg, m, k, l.N, read, fresh)
	if err != nil {
		return err
	}
	if !lineAchieved(l, observed, pending.from, pending.to) {
		return xerrors.Wrap(errReplan, "前の試行の結果が不明で、事後の状態から承認した効果の達成を確かめられません")
	}
	key, err := recordKey(recordResolution, m.Env, m.ExecutionID, k, l.N)
	if err != nil {
		return err
	}

	return lg.putJSON(ctx, key, resolutionRecord{
		Attempt: k, Line: l.N, IntentAttempt: pending.attempt, Observed: observed.String(),
		Written: d.now().UTC().Format(time.RFC3339Nano),
	})
}

// observeRecorded は、試行 k の行 n の読み取りの意図を記録し、fresh でいまの時刻の失効とルールを照らし直してから送り、
// 応答の要求 ID を結果として記録します（意図を記録できなければ読まない）。照らし直しが落ちれば、送らなかったことを
// 結果に記録してその誤りを返す。1つの行の読み取りは試行ごとに1回なので、番号は 1 です。
func observeRecorded(ctx context.Context, d deps, svc services, lg ledger, m manifest, k, n int, read precondition, fresh func([]string, string, string) error) (observation, error) {
	key, err := readKey(m.Env, m.ExecutionID, k, n, 1)
	if err != nil {
		return observation{}, err
	}
	resultKey, err := readResultKey(m.Env, m.ExecutionID, k, n, 1)
	if err != nil {
		return observation{}, err
	}
	if err := lg.putJSON(ctx, key, readRecord{Attempt: k, Line: n, Index: 1, Argv: read.Argv, Written: d.now().UTC().Format(time.RFC3339Nano)}); err != nil {
		return observation{}, xerrors.Wrap(err, "読み取りを記録できず、読みません")
	}
	result := readResultRecord{Attempt: k, Line: n, Index: 1}
	if err := fresh(read.Argv, actionAllow, ""); err != nil {
		result.NotSent, result.Written = notSentReason(err), d.now().UTC().Format(time.RFC3339Nano)
		if perr := lg.putJSON(ctx, resultKey, result); perr != nil {
			return observation{}, xerrors.Wrap(errRecord, "読まなかったことを記録できません")
		}

		return observation{}, err
	}

	observed, r, err := observe(ctx, svc, read.Op)
	if err != nil {
		return observation{}, recordReadFailure(ctx, d, lg, resultKey, result, r, err)
	}
	if r.RequestID == "" {
		return observation{}, xerrors.Wrap(errAWS, "読み取りの応答に要求 ID がありません")
	}
	result.RequestID, result.Written = r.RequestID, d.now().UTC().Format(time.RFC3339Nano)
	if err := lg.putJSON(ctx, resultKey, result); err != nil {
		return observation{}, xerrors.Wrap(errRecord, "読み取りの結果を記録できません")
	}

	return observed, nil
}

// recordReadFailure は、失敗した読み取り（err）の応答が要求 ID を持てば、その要求 ID とエラーの code（読めなければ
// unknownCode）を読み取りの結果に記録して err を返します（照合が要求 ID で event に当てる。ADR-0606 決定17）。要求 ID が
// 無ければ記録しない。記録できなければ errRecord です。
func recordReadFailure(ctx context.Context, d deps, lg ledger, key string, result readResultRecord, r callResult, err error) error {
	if r.RequestID == "" {
		return err
	}
	result.RequestID, result.ErrorCode, result.Written = r.RequestID, r.Code, d.now().UTC().Format(time.RFC3339Nano)
	if result.ErrorCode == "" {
		result.ErrorCode = unknownCode
	}
	if perr := lg.putJSON(ctx, key, result); perr != nil {
		return xerrors.Wrap(errRecord, "失敗した読み取りの結果を記録できません")
	}

	return err
}

// sendLine は、1行の意図を記録し、ready で照らし直してから AWS へ1回送り、結果を記録します。意図を記録できなければ
// 送らない。照らし直しが落ちれば、送らなかったことを結果に記録して止まる。AWS が処理しなかったと決められる応答
// （classify の Answered）だけを結果に記録し、ほかの失敗と、送った後に結果を記録できないときは errResultUnknown。
func sendLine(ctx context.Context, d deps, svc services, lg ledger, m manifest, l manifestLine, k int, ready func() error) error {
	intentKey, err := recordKey(recordIntent, m.Env, m.ExecutionID, k, l.N)
	if err != nil {
		return err
	}
	resultKey, err := recordKey(recordResult, m.Env, m.ExecutionID, k, l.N)
	if err != nil {
		return err
	}
	if err := lg.putJSON(ctx, intentKey, intentRecord{Attempt: k, Line: l.N, Argv: l.Argv, Written: d.now().UTC().Format(time.RFC3339Nano)}); err != nil {
		return xerrors.Wrap(err, "意図を記録できず、送りません")
	}
	res := resultRecord{Attempt: k, Line: l.N, RequestIDs: []string{}}
	if err := ready(); err != nil {
		res.NotSent, res.Written = notSentReason(err), d.now().UTC().Format(time.RFC3339Nano)
		if perr := lg.putJSON(ctx, resultKey, res); perr != nil {
			return xerrors.Wrap(errRecord, "送らなかったことを記録できません")
		}

		return err
	}

	md, sendErr := send(ctx, svc, l.Op)
	r := classify(sendErr, md)
	if !r.Answered {
		return xerrors.Wrap(errResultUnknown, "応答から AWS が処理したかを決められません")
	}
	res.Requests, res.Written = 1, d.now().UTC().Format(time.RFC3339Nano)
	if r.RequestID != "" {
		res.RequestIDs = []string{r.RequestID}
	}
	if sendErr != nil {
		res.ErrorCode = r.Code
	}
	if err := lg.putJSON(ctx, resultKey, res); err != nil {
		return xerrors.Wrap(errResultUnknown, "結果を記録できません")
	}
	if sendErr != nil {
		return awsError(errAWS, serviceID(l.Op.Service), camelName(l.Op.Operation), sendErr)
	}

	return nil
}

func notSentReason(err error) string {
	if xerrors.Is(err, errManifestExpired) {
		return "expired"
	}

	return "denied"
}
