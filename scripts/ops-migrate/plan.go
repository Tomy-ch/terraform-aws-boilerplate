package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// manifestTTL は、plan の作成から manifest の失効までの長さです。
const manifestTTL = 24 * time.Hour

var (
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	commitPattern     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	regionFlagPattern = regexp.MustCompile(`^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]$`)
	bucketPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	// versionIDPattern は、公開の出力と起動の入力へ渡す S3 の版 ID の形です。
	versionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,1000}$`)
)

// commonFlags は、plan・apply・verify が共に受ける値です。
type commonFlags struct {
	Env         string
	ExecutionID string
	Control     string
	Bucket      string
	Region      string
	RoleARN     string
}

// planFlags は、plan の起動の値です。ApplyRoleARN は、apply を実行する role（manifest の期待する role）です。
// Regions は、照合で LookupEvents を引くリージョンの `,` 区切りの並びで、-region を含む。AllowedRegionsFile は
// modules/default-regions の outputs.tf の path で、Regions はその集合の中に限る。
type planFlags struct {
	commonFlags
	Regions            string
	AllowedRegionsFile string
	Migration          string
	ApplyRoleARN       string
	Repository         string
	Commit             string
}

func (f commonFlags) validate() error {
	switch {
	case !recordEnvPattern.MatchString(f.Env):
		return xerrors.Wrap(errUsage, "-env の形が誤っています")
	case !executionPattern.MatchString(f.ExecutionID) || !sessionNamePattern.MatchString(f.ExecutionID):
		return xerrors.Wrap(errUsage, "-execution-id の形が誤っています")
	case f.Control == "":
		return xerrors.Wrap(errUsage, "-control がありません")
	case !bucketPattern.MatchString(f.Bucket):
		return xerrors.Wrap(errUsage, "-ledger-bucket の形が誤っています")
	case !regionFlagPattern.MatchString(f.Region):
		return xerrors.Wrap(errUsage, "-region の形が誤っています")
	case !roleARNPattern.MatchString(f.RoleARN):
		return xerrors.Wrap(errUsage, "-role-arn の形が誤っています")
	}

	return nil
}

type loadedControl struct {
	rules  []compiledRule
	digest string
}

// loadControl は、制御ファイルを読み、静的な検査（ADR-0606 決定9-11）を掛け、照合に使える形と digest を返します。
// 検査が落ちれば errViolation です。
func loadControl(workdir, path string, now time.Time) (loadedControl, error) {
	file := path
	if !filepath.IsAbs(file) {
		file = filepath.Join(workdir, file)
	}
	src, err := readFile(file)
	if err != nil {
		return loadedControl{}, xerrors.Wrapf(err, "%s", path)
	}
	c, err := decodeControl(src)
	if err != nil {
		return loadedControl{}, xerrors.Wrapf(err, "%s", path)
	}
	findings, _, err := checkControl(c, now)
	if err != nil {
		return loadedControl{}, xerrors.Wrapf(err, "%s", path)
	}
	if len(findings) > 0 {
		return loadedControl{}, xerrors.Wrapf(errViolation, "%s: %d 件（ops-migrate check で確かめる）", path, len(findings))
	}
	rules := make([]compiledRule, 0, len(c.Rules))
	for _, r := range c.Rules {
		cr, err := compileRule(r)
		if err != nil {
			return loadedControl{}, err
		}
		rules = append(rules, cr)
	}
	sum := sha256.Sum256(src)

	return loadedControl{rules: rules, digest: hex.EncodeToString(sum[:])}, nil
}

// auditControl は、verify のために制御ファイルを読み、各ルールを照合に使える形にして digest を返します。静的な検査は
// 掛けない（plan の時点で通っている。digest を manifest と照らす）。ルールの期限は、照合が各 event の時刻で評価する。
// 読めなければ errRead、解釈できなければ errShape です。
func auditControl(workdir, path string) (loadedControl, error) {
	file := path
	if !filepath.IsAbs(file) {
		file = filepath.Join(workdir, file)
	}
	src, err := readFile(file)
	if err != nil {
		return loadedControl{}, err
	}
	c, err := decodeControl(src)
	if err != nil {
		return loadedControl{}, err
	}
	rules := make([]compiledRule, 0, len(c.Rules))
	for _, r := range c.Rules {
		cr, err := compileRule(r)
		if err != nil {
			return loadedControl{}, xerrors.Wrap(errShape, "ルールを照合の形にできません")
		}
		rules = append(rules, cr)
	}
	sum := sha256.Sum256(src)

	return loadedControl{rules: rules, digest: hex.EncodeToString(sum[:])}, nil
}

// planLines は、移行のファイルの行から manifest の行を組みます（plan の planner）。置き換えの後の argv を、
// 組み込みの拒否・制御ファイルの照合・manifest に使う（ADR-0606 決定1・4・11）。各行の書き込みは phase: apply の
// ルールに allow か approve で当たり、前提の読み取りは phase: plan と phase: apply の両方で allow に当たらなければ
// errDenied です（plan が読み、apply が書き込みの直前に読み直す）。前提の期待は観測で埋める。ルールの期限は、各読み取り
// の直前に clock の時刻で照らす。
func planLines(ctx context.Context, svc services, rules []compiledRule, mig migration, env, account string, clock func() time.Time) ([]manifestLine, error) {
	lines := make([]manifestLine, 0, len(mig.Lines))
	for i, argv := range mig.Lines {
		l, err := planLine(ctx, svc, rules, argv, i+1, env, account, clock)
		if err != nil {
			return nil, atLine(i+1, err)
		}
		lines = append(lines, l)
	}

	return lines, nil
}

// planLine は、移行のファイルの n 行目 argv から manifest の行を組みます（planLines の1行）。
func planLine(ctx context.Context, svc services, rules []compiledRule, raw []string, n int, env, account string, clock func() time.Time) (manifestLine, error) {
	argv, err := substituteAccount(raw, account)
	if err != nil {
		return manifestLine{}, err
	}
	op, err := parseLine(argv)
	if err != nil {
		return manifestLine{}, err
	}
	d := decide(rules, argv, phaseApply, env, clock())
	if d.Action != actionAllow && d.Action != actionApprove {
		return manifestLine{}, xerrors.Wrapf(errDenied, "apply の段で許されません（%s）", d.Cause)
	}
	if d.Action == actionApprove && cientry.OpsMergeApproved(env) {
		return manifestLine{}, xerrors.Wrapf(errMergeApprove, "approve のルール %q に当たります", d.Rule)
	}
	g, ok := guards[[2]string{op.Service, op.Operation}]
	if !ok {
		return manifestLine{}, xerrors.Wrap(errUnknownOp, "前提を組めない操作です")
	}
	read := g.read(op.Args)
	readArgv, err := generateArgv(read)
	if err != nil {
		return manifestLine{}, err
	}
	for _, phase := range []string{phaseApply, phasePlan} {
		if rd := decide(rules, readArgv, phase, env, clock()); rd.Action != actionAllow {
			return manifestLine{}, xerrors.Wrapf(errDenied, "前提の読み取りが phase: %s で許されません（%s）", phase, rd.Cause)
		}
	}
	observed, _, err := observe(ctx, svc, read)
	if err != nil {
		return manifestLine{}, err
	}
	if !g.ready(observed) {
		return manifestLine{}, xerrors.Wrap(errPrecondition, "対象が書き込める状態ではありません")
	}

	return manifestLine{
		N: n, Op: op, Argv: argv,
		Preconditions: []precondition{{Op: read, Argv: readArgv, Expect: observed.String()}},
		Action:        d.Action, Rule: d.Rule, Counts: d.Counts,
		Resume: opCatalog[[2]string{op.Service, op.Operation}].resume, PublicSummary: lineSummary(op),
	}, nil
}

// runPlan は、読み取りだけを行い、manifest を証跡の Bucket の、plan の session の AssumedRoleId の下の key に
// `If-None-Match: *` で置き、その key と、Put が返した版 ID と digest を出します（ADR-0606 決定3-5・12・16）。
func runPlan(ctx context.Context, f planFlags, workdir string, out io.Writer, d deps) error {
	switch {
	case !validMigrationPath(f.Migration, f.Control):
		return xerrors.Wrap(errUsage, "-migration が、ops/ の下の正規化した相対 path の、制御ファイルでないファイルではありません")
	case !roleARNPattern.MatchString(f.ApplyRoleARN):
		return xerrors.Wrap(errUsage, "-apply-role-arn の形が誤っています")
	case !repositoryPattern.MatchString(f.Repository):
		return xerrors.Wrap(errUsage, "-repository の形が誤っています")
	case !commitPattern.MatchString(f.Commit):
		return xerrors.Wrap(errUsage, "-commit は40桁の16進ではありません")
	}
	regions, err := parseRegions(f.Regions, f.Region)
	if err != nil {
		return err
	}
	if err := checkRegions(workdir, f, regions); err != nil {
		return err
	}

	now := d.now()
	ctl, err := loadControl(workdir, f.Control, now)
	if err != nil {
		return err
	}
	src, err := readMigration(workdir, f.Migration)
	if err != nil {
		return xerrors.Wrapf(err, "%s", f.Migration)
	}
	mig, err := decodeMigration(src)
	if err != nil {
		return xerrors.Wrapf(err, "%s", f.Migration)
	}
	mechanism, err := d.selfDigest()
	if err != nil {
		return xerrors.Wrapf(errRead, "機構の binary の digest を取れません: %v", err)
	}

	s, err := assumeRole(ctx, d, f.Region, f.RoleARN, f.ExecutionID)
	if err != nil {
		return err
	}
	svc := d.services(f.Region, s)
	lines, err := planLines(ctx, svc, ctl.rules, mig, f.Env, s.Account, d.now)
	if err != nil {
		return err
	}
	blob := sha256.Sum256(src)
	m := manifest{
		Format: manifestFormat, ExecutionID: f.ExecutionID, Repository: f.Repository, Commit: f.Commit,
		MigrationPath: f.Migration, MigrationBlob: "sha256:" + hex.EncodeToString(blob[:]),
		Env: f.Env, Account: s.Account, Partition: s.Partition, Region: f.Region, Regions: regions, ExpectedRole: f.ApplyRoleARN,
		MechanismDigest: mechanism, ControlPath: f.Control, ControlDigest: ctl.digest,
		Created: now.UTC().Format(time.RFC3339), Expires: now.Add(manifestTTL).UTC().Format(time.RFC3339),
		PlanSession: planSessionRecord{
			SessionARN: s.ARN, AssumedRoleID: s.AssumedRoleID, AccessKeyID: s.AccessKeyID,
			Started: s.Started.UTC().Format(time.RFC3339Nano), CredentialExpiry: s.Expires.UTC().Format(time.RFC3339Nano),
		},
		Lines: lines,
	}
	body, err := encodeManifest(m)
	if err != nil {
		return err
	}
	key, err := manifestKey(f.Env, f.ExecutionID, s.AssumedRoleID)
	if err != nil {
		return err
	}
	approve, err := approveLineDigests(lines)
	if err != nil {
		return err
	}
	version, err := ledger{api: svc.ledger, bucket: f.Bucket}.put(ctx, key, body)
	if err != nil {
		return err
	}
	if err := printSummaries(out, lines); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "manifest_key=%s\nmanifest_digest=%s\nmanifest_version_id=%s\nexecution_id=%s\napprove_line_digests=%s\n",
		key, digestOf(body), version, f.ExecutionID, strings.Join(approve, " ")); err != nil {
		return xerrors.Wrap(errOutput, "manifest の key・digest・版 ID・実行 ID・approve の行の digest を出せません")
	}

	return nil
}

const migrationDir = "ops"

func validMigrationPath(p, control string) bool {
	return strings.HasPrefix(p, migrationDir+"/") && path.Clean(p) == p && p != path.Clean(control)
}

// readMigration は、移行のファイル p（validMigrationPath を通った `ops/` の下の相対 path）を、workdir の `ops` を root に
// 開いて読みます。`ops` が symlink か directory でなければ読まず、`ops` の下の symlink は `ops` の外へ出れば読まない。
// 読めなければ errRead です。
func readMigration(workdir, p string) ([]byte, error) {
	root, err := os.OpenRoot(workdir)
	if err != nil {
		return nil, xerrors.Wrapf(errRead, "%v", err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(migrationDir)
	if err != nil {
		return nil, xerrors.Wrapf(errRead, "%v", err)
	}
	if !info.IsDir() {
		return nil, xerrors.Wrapf(errRead, "%s が directory ではないか symlink です", migrationDir)
	}
	ops, err := root.OpenRoot(migrationDir)
	if err != nil {
		return nil, xerrors.Wrapf(errRead, "%v", err)
	}
	defer func() { _ = ops.Close() }()
	src, err := ops.ReadFile(strings.TrimPrefix(p, migrationDir+"/"))
	if err != nil {
		return nil, xerrors.Wrapf(errRead, "%v", err)
	}

	return src, nil
}

func printSummaries(out io.Writer, lines []manifestLine) error {
	masked := 0
	for _, l := range lines {
		if !publicdiag.Valid(l.PublicSummary) {
			masked++

			continue
		}
		if _, err := fmt.Fprintln(out, l.PublicSummary); err != nil {
			return xerrors.Wrap(errOutput, "要約を出せません")
		}
	}
	if masked > 0 {
		if _, err := fmt.Fprintf(out, "伏せた要約: %d\n", masked); err != nil {
			return xerrors.Wrap(errOutput, "要約を出せません")
		}
	}

	return nil
}

// checkRegions は照合時の `LookupEvents` が ops role のリージョン Deny に当たらないよう、manifest
// のリージョンを制限する（deployment-identity/ADR-0201 決定24）。
func checkRegions(workdir string, f planFlags, regions []string) error {
	if f.AllowedRegionsFile == "" {
		return xerrors.Wrap(errUsage, "-allowed-regions-file がありません")
	}
	path := f.AllowedRegionsFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(workdir, path)
	}
	src, err := readFile(path)
	if err != nil {
		return xerrors.Wrapf(err, "%s", f.AllowedRegionsFile)
	}
	allowed, err := allowedRegions(src, roleARNPattern.FindStringSubmatch(f.RoleARN)[1], f.Region)
	if err != nil {
		return err
	}
	for _, r := range regions {
		if !slices.Contains(allowed, r) {
			return xerrors.Wrapf(errUsage, "-regions の %s は、role が引けるリージョンの集合の外です", r)
		}
	}

	return nil
}

// allowedRegions は、modules/default-regions の output by_partition の partition の key の `toset([...])` を返します。
// key が無い partition では region だけを返す（ops の role の region の Deny と同じ）。文字列の literal でない key を含む
// 宣言と、ほかの宣言の形は errRegionSet。
func allowedRegions(src []byte, partition, region string) ([]string, error) {
	file, diags := hclsyntax.ParseConfig(src, "outputs.tf", hcl.InitialPos)
	if diags.HasErrors() {
		return nil, xerrors.Wrap(errRegionSet, "HCL を解釈できません")
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, errRegionSet
	}
	for _, b := range body.Blocks {
		if b.Type != "output" || len(b.Labels) != 1 || b.Labels[0] != "by_partition" {
			continue
		}
		value, ok := b.Body.Attributes["value"]
		if !ok {
			return nil, xerrors.Wrap(errRegionSet, "value がありません")
		}
		obj, ok := value.Expr.(*hclsyntax.ObjectConsExpr)
		if !ok {
			return nil, xerrors.Wrap(errRegionSet, "object ではありません")
		}
		// 読めない key を、対象の partition の key が無いこと（region だけに落とす）と取り違えない。
		var found hclsyntax.Expression
		for _, item := range obj.Items {
			key, diags := item.KeyExpr.Value(nil)
			if diags.HasErrors() || key.Type() != cty.String || key.IsNull() {
				return nil, xerrors.Wrap(errRegionSet, "partition の key が文字列の literal ではありません")
			}
			if key.AsString() == partition && found == nil {
				found = item.ValueExpr
			}
		}
		if found != nil {
			return regionLiterals(found)
		}

		return []string{region}, nil
	}

	return nil, xerrors.Wrap(errRegionSet, "output by_partition がありません")
}

func regionLiterals(expr hclsyntax.Expression) ([]string, error) {
	call, ok := expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "toset" || len(call.Args) != 1 {
		return nil, xerrors.Wrap(errRegionSet, "toset([...]) ではありません")
	}
	tuple, ok := call.Args[0].(*hclsyntax.TupleConsExpr)
	if !ok || len(tuple.Exprs) == 0 {
		return nil, xerrors.Wrap(errRegionSet, "空か、一覧ではありません")
	}
	regions := make([]string, 0, len(tuple.Exprs))
	for _, e := range tuple.Exprs {
		v, diags := e.Value(nil)
		if diags.HasErrors() || v.Type() != cty.String || !regionFlagPattern.MatchString(v.AsString()) {
			return nil, xerrors.Wrap(errRegionSet, "リージョンの名前の文字列でない要素があります")
		}
		regions = append(regions, v.AsString())
	}

	return regions, nil
}
