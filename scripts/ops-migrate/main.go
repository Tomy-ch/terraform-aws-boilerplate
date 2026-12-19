// ops-migrate は、Terraform の宣言の外の AWS の書き込みを、承認した manifest だけで行い記録する機構です（ADR-0606）。
//
//	ops-migrate check -control <path>
//	ops-migrate plan   <共通> -regions <region,...> -allowed-regions-file <outputs.tf> -migration <path> -apply-role-arn <arn> -repository <owner/repo> -commit <sha>
//	ops-migrate apply  <共通> -manifest-key <key> -digest <hex> -version-id <id> -repository <owner/repo> -run-id <id> [-approve-run-id <id>]
//	ops-migrate verify <共通> -manifest-key <key> -ledger-key-arn <arn> [-lag <duration>]
//
// 共通は -env・-execution-id・-control・-ledger-bucket・-region・-role-arn（引き受ける role）です。-approve-run-id は、
// 承認者を持つ env の apply だけが受け、デプロイブランチの merge を承認とする env では使い方の誤りです。
//
// check は、制御ファイルを読み、ADR-0606 決定9-11 の静的な検査を掛けます。本検査の前に、同じ起動の中で、落ちるべき
// 制御ファイル（canary）に同じ検査を当て、落ちなければ本検査を行わずに失敗します（ADR-0702 決定25）。
// plan は読み取りだけを行い、manifest を証跡の Bucket に置いて、その key と digest と版 ID を出す。apply は承認した digest の manifest
// の行を、意図・送信・結果の記録とともに実行する。verify は CloudTrail の管理 event を記録と照らす。plan・apply・verify
// は GitHub Actions の OIDC の token で role を引き受け、AWS を aws-sdk-go-v2 で呼ぶ。
//
// 終了コードは、通れば 0、違反・canary の不成立・照合の所見は 1、結果不明の停止は 3、照合待ちは 4、それ以外の失敗（使い方の誤り・
// 読めない入力・解釈できない制御ファイル・承認や照合の不一致・AWS のエラー）は 2 です。
// 機構は外部のプログラムを起動しません（ADR-0606 決定7）。
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const toolName = "ops-migrate"

var (
	errUsage      = xerrors.New("引数が正しくありません")
	errRead       = xerrors.New("入力を読めません")
	errShape      = xerrors.New("制御ファイルの形が誤っています")
	errNoRules    = xerrors.New("ルールが0件です")
	errReason     = xerrors.New("reason が空か空白だけです")
	errExpired    = xerrors.New("expires を過ぎています")
	errRegexp     = xerrors.New("正規表現を解釈できません")
	errMatchForm  = xerrors.New("match の形が誤っています")
	errBuiltin    = xerrors.New("組み込みの拒否に当たります")
	errDeadRule   = xerrors.New("上のルールに覆われて当たりません")
	errOverlap    = xerrors.New("上の allow が下の approve と重なります")
	errCountTail  = xerrors.New("count の後に、範囲と argv の重なりうる終端のルールがありません")
	errPhase      = xerrors.New("phase: apply がありません")
	errCanary     = xerrors.New("canary が期待どおりに落ちません")
	errViolation  = xerrors.New("制御ファイルの検査が落ちました")
	errUnknownOp  = xerrors.New("型付きの操作の一覧にない操作です")
	errOpArgs     = xerrors.New("操作の引数が誤っています")
	errRecordKey  = xerrors.New("記録の key を組めません")
	errEncode     = xerrors.New("符号化できません")
	errNoArgvHead = xerrors.New("argv にサービスと操作がありません")

	errMigration       = xerrors.New("移行のファイルの形が誤っています")
	errManifest        = xerrors.New("manifest を読めません")
	errDenied          = xerrors.New("制御ファイルが許しません")
	errPrecondition    = xerrors.New("前提が成り立ちません")
	errOIDC            = xerrors.New("OIDC の token を取れません")
	errAssume          = xerrors.New("role を引き受けられません")
	errAWS             = xerrors.New("AWS がエラーを返しました")
	errRecord          = xerrors.New("記録を読み書きできません")
	errRecordExists    = xerrors.New("記録の key が既に在ります")
	errRecordMissing   = xerrors.New("記録がありません")
	errMismatch        = xerrors.New("manifest が実行の値と一致しません")
	errManifestExpired = xerrors.New("manifest が失効しています")
	errGitHub          = xerrors.New("GitHub の REST を読めません")
	errNotApproved     = xerrors.New("承認がありません")
	errMergeApprove    = xerrors.New("デプロイブランチの merge を承認とする env では approve を扱いません")
	errAttemptActive   = xerrors.New("前の試行が終わっていません")
	errAttemptTaken    = xerrors.New("試行の番号をほかの起動が取りました")
	errManifestEnded   = xerrors.New("この manifest は前の試行の AWS のエラーで終わっています")
	errReplan          = xerrors.New("再計画と再承認が要ります")
	errRegionSet       = xerrors.New("リージョンの集合の宣言を読めません")
	errResultUnknown   = xerrors.New("結果不明のため後続を止めました")
	errTrail           = xerrors.New("CloudTrail を引けません")
	errVerifyFindings  = xerrors.New("照合に所見があります")
	errVerifyPending   = xerrors.New("照合待ちです（CloudTrail の配信を待つ間）")
	errRedirect        = xerrors.New("redirect を辿りません")
	errOutput          = xerrors.New("出力を書けません")
)

// deps は、run が外界に触れる口です。テストは偽物に差し替える。
type deps struct {
	now        func() time.Time
	getenv     func(string) string
	http       *http.Client
	sts        func(region string) stsAPI
	services   func(region string, s session) services
	selfDigest func() (string, error)
	sleep      func(context.Context, time.Duration) error
}

func main() {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ %s: %v\n", toolName, err)
		os.Exit(2)
	}
	client := newHTTPClient()
	d := deps{
		now:    time.Now,
		getenv: os.Getenv,
		http:   client,
		sts: func(region string) stsAPI {
			return sts.NewFromConfig(awsConfig(region, aws.AnonymousCredentials{}, client))
		},
		services:   func(region string, s session) services { return newServices(region, s, client) },
		selfDigest: selfDigest,
		sleep: func(ctx context.Context, wait time.Duration) error {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
	}
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, wd, d))
}

func selfDigest() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", xerrors.Wrapf(errRead, "%v", err)
	}
	b, err := os.ReadFile(filepath.Clean(exe))
	if err != nil {
		return "", xerrors.Wrapf(errRead, "%v", err)
	}
	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:]), nil
}

// plan・apply・verify の失敗は、入力値や AWS の応答を公開しないよう `publicError` で整形する（ADR-0606 決定18）。
func run(ctx context.Context, args []string, stdout, stderr io.Writer, workdir string, d deps) int {
	err := dispatch(ctx, args, stdout, workdir, d)
	switch {
	case err == nil:
	case len(args) > 0 && args[0] == "check":
		fmt.Fprintf(stderr, "❌ %s: %s\n", toolName, oneLine(err.Error()))
	default:
		fmt.Fprintf(stderr, "❌ %s: %s\n", toolName, publicError(err))
	}

	return exitCode(err)
}

// publicSentinels は、publicError が名指す sentinel を、具体的なものから順に並べたものです。
var publicSentinels = []error{
	errResultUnknown, errManifestEnded, errReplan, errAttemptActive, errAttemptTaken, errPrecondition, errManifestExpired,
	errMergeApprove, errNotApproved, errMismatch, errDenied, errBuiltin, errUnknownOp, errOpArgs, errMigration, errManifest,
	errAssume, errOIDC, errAWS, errTrail, errGitHub, errRecordExists, errRecordMissing, errRecordKey, errRecord,
	errVerifyFindings, errVerifyPending, errOutput, errRedirect, errViolation, errNoRules, errShape, errRegionSet, errRead, errEncode, errUsage,
}

// publicError は、公開してよい形の1行です。sentinel の文と、行の番号と、publicdiag の文法に合う診断だけから成り、
// 入力の値・argv・AWS のエラーの文を含めない。
func publicError(err error) string {
	msg := "失敗しました"
	for _, s := range publicSentinels {
		if xerrors.Is(err, s) {
			msg = s.Error()

			break
		}
	}
	var le lineError
	if xerrors.As(err, &le) {
		msg += fmt.Sprintf("（行 %d）", le.n)
	}
	var de diagError
	if xerrors.As(err, &de) && publicdiag.Valid(de.line) {
		msg += " " + de.line
	}

	return msg
}

// lineError は、manifest か移行のファイルの行の番号を、公開の出力へ渡すエラーです。
type lineError struct {
	n   int
	err error
}

func (e lineError) Error() string { return fmt.Sprintf("行 %d: %s", e.n, e.err.Error()) }
func (e lineError) Unwrap() error { return e.err }

func atLine(n int, err error) error { return lineError{n: n, err: err} }

func dispatch(ctx context.Context, args []string, stdout io.Writer, workdir string, d deps) error {
	if len(args) == 0 {
		return xerrors.Wrap(errUsage, "サブコマンドがありません（check・plan・apply・verify）")
	}

	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c commonFlags
	common := func() { commonFlagsOn(fs, &c) }
	parse := func(validate bool) error { return parseFlags(fs, args[1:], &c, validate) }

	switch args[0] {
	case "check":
		path := fs.String("control", "", "制御ファイルの path")
		if err := parse(false); err != nil {
			return err
		}
		if *path == "" {
			return xerrors.Wrap(errUsage, "check -control <path>")
		}

		return runCheck(workdir, *path, stdout, d.now(), builtinCanary)
	case "plan":
		var f planFlags
		common()
		fs.StringVar(&f.Migration, "migration", "", "移行のファイルの path（ops/ の下の正規化した相対 path）")
		fs.StringVar(&f.Regions, "regions", "", "照合で LookupEvents を引くリージョンの , 区切りの並び（-region を含む）")
		fs.StringVar(&f.AllowedRegionsFile, "allowed-regions-file", "", "modules/default-regions の outputs.tf の path")
		fs.StringVar(&f.ApplyRoleARN, "apply-role-arn", "", "apply を実行する role の ARN")
		fs.StringVar(&f.Repository, "repository", "", "owner/repo")
		fs.StringVar(&f.Commit, "commit", "", "commit の SHA")
		if err := parse(true); err != nil {
			return err
		}
		f.commonFlags = c

		return runPlan(ctx, f, workdir, stdout, d)
	case "apply":
		var f applyFlags
		common()
		fs.StringVar(&f.ManifestKey, "manifest-key", "", "plan が出した manifest の key")
		fs.StringVar(&f.Digest, "digest", "", "manifest の digest")
		fs.StringVar(&f.VersionID, "version-id", "", "manifest の版 ID")
		fs.StringVar(&f.Repository, "repository", "", "owner/repo")
		fs.StringVar(&f.RunID, "run-id", "", "apply を起動した run の ID")
		fs.StringVar(&f.ApproveRunID, "approve-run-id", "", "approve の行の再確認を受けた run の ID")
		if err := parse(true); err != nil {
			return err
		}
		f.commonFlags = c

		return runApply(ctx, f, workdir, stdout, d)
	case "verify":
		var f verifyFlags
		common()
		fs.StringVar(&f.ManifestKey, "manifest-key", "", "plan が出した manifest の key")
		fs.DurationVar(&f.Lag, "lag", 15*time.Minute, "CloudTrail の配信を待つ猶予")
		fs.StringVar(&f.LedgerKeyARN, "ledger-key-arn", "", "証跡の鍵の ARN")
		if err := parse(true); err != nil {
			return err
		}
		f.commonFlags = c

		return runVerify(ctx, f, workdir, stdout, d)
	}

	return xerrors.Wrapf(errUsage, "知らないサブコマンド %q", args[0])
}

// commonFlagsOn は、plan・apply・verify が共に受ける flag を fs に置き、c に読ませます。
func commonFlagsOn(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.Env, "env", "", "env の名前")
	fs.StringVar(&c.ExecutionID, "execution-id", "", "一回限りの実行 ID")
	fs.StringVar(&c.Control, "control", "", "制御ファイルの path")
	fs.StringVar(&c.Bucket, "ledger-bucket", "", "証跡の Bucket の名前")
	fs.StringVar(&c.Region, "region", "", "region")
	fs.StringVar(&c.RoleARN, "role-arn", "", "引き受ける role の ARN")
}

// parseFlags は、args を fs で読み、余分な位置の引数を拒みます。validate が真なら共通の値の形も確かめる。読めなければ
// errUsage です。
func parseFlags(fs *flag.FlagSet, args []string, c *commonFlags, validate bool) error {
	if err := fs.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	if fs.NArg() != 0 {
		return xerrors.Wrapf(errUsage, "余分な引数 %q", fs.Args())
	}
	if validate {
		return c.validate()
	}

	return nil
}

func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case xerrors.Is(err, errResultUnknown):
		return 3
	case xerrors.Is(err, errVerifyPending):
		return 4
	case xerrors.Is(err, errViolation), xerrors.Is(err, errCanary), xerrors.Is(err, errVerifyFindings):
		return 1
	default:
		return 2
	}
}
