package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"terraform-aws-boilerplate/scripts/lib/harden"
	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	workflowFile = ".github/workflows/terraform-gates.yaml"
	regoJob      = "tf-policy-rego"
	verifyJob    = "tf-policy"
	planJob      = "tf-policy-plan"
	// buildCheck・runCheck・buildCommand は、2つの job が最初に置く3つの run: です。go -C の -o は -C の置き場からの
	// 相対なので、../ でリポジトリ直下の tmp/bin に置く。GOWORK=off と -mod=readonly は、go.work や vendor の自動の選択で、
	// この検査が読まない置き場のソースがビルドに入るのを止める。
	buildCheck   = "GOWORK=off go -C scripts build -mod=readonly -o ../tmp/bin/policy-rego-check ./policy-rego-check"
	runCheck     = "./tmp/bin/policy-rego-check"
	buildCommand = "GOWORK=off go -C scripts build -mod=readonly -o ../tmp/bin/policy-rego ./policy-rego"
	runShard     = `./tmp/bin/policy-rego shard -shard "$SHARD"`
	runVerify    = `./tmp/bin/policy-rego verify -reports "$REPORTS" -shards "$TF_POLICY_SHARDS" -rego-result "$REGO" -plan-result "$PLAN"`
	// reportsTemp は、集約の job が shard の報告を受け取る置き場です。checkout の外の、job ごとに空の置き場にする ——
	// checkout の中に置くと、取得が飛ばされても、木に置かれた同じ名前の報告を今回の報告として読む。
	reportsTemp = "${{ runner.temp }}/tf-policy-reports"
	// hardenedAlways は、失敗しても報告を上げる upload の if: です（egress-check が hardening の成功で始めることを求める）。
	hardenedAlways = "(steps.harden-runner.outcome == 'success' || steps.harden-runner-retry.outcome == 'success') && always()"
)

var (
	// topKeys・jobKeys は、workflow と2つの job が持ってよい鍵です。env・defaults・container は、run: の起動や道具の
	// 解決を変えうるので置けない。
	topKeys = []string{"name", "run-name", "on", "permissions", "concurrency", "jobs"}
	jobKeys = map[string][]string{
		regoJob:   {"name", "runs-on", "timeout-minutes", "permissions", "strategy", "steps"},
		verifyJob: {"needs", "if", "runs-on", "timeout-minutes", "permissions", "steps"},
	}
	usesKeys = []string{"name", "id", "uses", "with", "if", "continue-on-error", "timeout-minutes"}
	// artifactKeys は、artifact の step が持ってよい鍵です。download は条件も失敗の無視も持てない。upload の if: は
	// hardenedAlways に限る。
	artifactKeys = []string{"name", "uses", "with", "if"}
	// fixedKeys は、checkout と setup-mise が持ってよい鍵です。条件や失敗の無視で、取得や道具の導入を飛ばさせない。
	fixedKeys    = []string{"name", "uses", "with"}
	recoveryKeys = []string{"name", "if", "continue-on-error", "timeout-minutes", "run"}
	runKeys      = []string{"name", "run", "env"}
)

// runStep は、run: の step の期待です。env はちょうどこの組でなければならない。
type runStep struct {
	run string
	env map[string]string
}

// step の種類。job の step は、種類の並びと、決めた入力にちょうど一致しなければならない。
const (
	kindHarden   = "hardening"
	kindRecovery = "hardening の再試行の準備"
	kindCheckout = "checkout"
	kindMise     = "setup-mise"
	kindUpload   = "upload-artifact"
	kindDownload = "download-artifact"
	kindRun      = "run"
)

// stepSpec は、job の1つの step の期待です。uses は外部の action なら `<名前>@`、ローカルの action ならパスそのもの。
// with が nil でなければ、入力はちょうどこの組でなければならない。
type stepSpec struct {
	kind string
	uses string
	with map[string]string
	run  runStep
}

const (
	localMise = "./.github/actions/setup-mise"
	// miseAuthExpr は、setup-mise に渡す、Actions が job ごとに発行する読み取りの権限の式です（値そのものではない）。
	miseAuthExpr = "${{ secrets.GITHUB_TOKEN }}"
)

// reportsWith は、shard の報告を渡す artifact の入力です。検査した木の外の置き場や、別の run の報告を読ませない。
var (
	checkoutWith = map[string]string{"persist-credentials": "false"}
	uploadWith   = map[string]string{"name": "tf-policy-rego-${{ matrix.shard }}", "path": "tmp/tf-policy/reports/", "if-no-files-found": "error", "retention-days": "1"}
	downloadWith = map[string]string{"pattern": "tf-policy-rego-*", "path": reportsTemp, "merge-multiple": "true"}
)

// jobSpec は、job の step の並びを返します。hardening の入力は限らない（egress-check が持つ）。setup-mise の入力は job
// ごとの道具に固定する —— 式で tools を差し替えれば、tf-job-lint の字面の判定にも当たらずに導入する道具を変えられる。
func jobSpec(id string, entry runStep) []stepSpec {
	tools := "go"
	if id == regoJob {
		tools = "aqua:open-policy-agent/conftest aqua:open-policy-agent/opa go"
	}
	head := []stepSpec{
		{kind: kindHarden, uses: "bullfrogsec/bullfrog@"},
		{kind: kindRecovery},
		{kind: kindHarden, uses: "bullfrogsec/bullfrog@"},
		{kind: kindCheckout, uses: "actions/checkout@", with: checkoutWith},
		{kind: kindMise, uses: localMise, with: map[string]string{"tools": tools, "github-token": miseAuthExpr}},
	}
	runs := []stepSpec{{kind: kindRun, run: runStep{run: buildCheck}}, {kind: kindRun, run: runStep{run: runCheck}},
		{kind: kindRun, run: runStep{run: buildCommand}}, {kind: kindRun, run: entry}}
	if id == regoJob {
		return slices.Concat(head, runs, []stepSpec{{kind: kindUpload, uses: "actions/upload-artifact@", with: uploadWith}})
	}

	return slices.Concat(head, []stepSpec{{kind: kindDownload, uses: "actions/download-artifact@", with: downloadWith}}, runs)
}

// readDoc は、path を1つの YAML の mapping として読みます。複数の文書、アンカー・エイリアス・マージキーは、検査が読む
// 値と GitHub が読む値を食い違わせうるので読めないとします。
func readDoc(path string) (*yaml.Node, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: %v", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: %v", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: YAML の文書が2つ以上あります", path)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: mapping として読めません", path)
	}
	if line := aliasLine(doc.Content[0]); line > 0 {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s:%d: アンカー・エイリアス・マージキーは使えません", path, line)
	}

	return doc.Content[0], nil
}

// aliasLine は、アンカー・エイリアス・マージキーを持つ最初のノードの行を返します。無ければ 0 です。
func aliasLine(n *yaml.Node) int {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || (n.Kind == yaml.ScalarNode && n.Tag == "!!merge") {
		return n.Line
	}
	for _, c := range n.Content {
		if line := aliasLine(c); line > 0 {
			return line
		}
	}

	return 0
}

// lookup は、mapping の key の値を返します。無ければ nil です。
func lookup(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}

	return nil
}

// keys は、mapping の鍵を並びのまま返します。
func keys(m *yaml.Node) []string {
	var out []string
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, m.Content[i].Value)
	}

	return out
}

// scalarMap は、mapping の値がすべて scalar なら鍵から値への写しを返します。
func scalarMap(m *yaml.Node) (map[string]string, bool) {
	if m.Kind != yaml.MappingNode {
		return nil, false
	}
	out := map[string]string{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i+1].Kind != yaml.ScalarNode {
			return nil, false
		}
		out[m.Content[i].Value] = m.Content[i+1].Value
	}

	return out, true
}

// checkWorkflow は、CI の Rego のテストの2つの job を読み、決めた形と違うところを違反として返します。
func checkWorkflow(root string) ([]string, error) {
	doc, err := readDoc(filepath.Join(root, workflowFile))
	if err != nil {
		return nil, err
	}
	var violations []string
	add := func(n *yaml.Node, format string, args ...any) {
		violations = append(violations, fmt.Sprintf("%s:%d: ", workflowFile, n.Line)+fmt.Sprintf(format, args...))
	}
	for i, k := range keys(doc) {
		if !slices.Contains(topKeys, k) {
			add(doc.Content[2*i], "workflow の %s: は置けません", k)
		}
	}
	jobs := lookup(doc, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s に jobs: がありません", workflowFile)
	}
	rego, verify := lookup(jobs, regoJob), lookup(jobs, verifyJob)
	if rego == nil || verify == nil || rego.Kind != yaml.MappingNode || verify.Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s に job %s と %s がありません", workflowFile, regoJob, verifyJob)
	}
	shards, v := matrixShards(rego)
	violations = append(violations, v...)
	if n := lookup(verify, "needs"); n == nil || n.Kind != yaml.SequenceNode || !slices.Equal(scalars(n), []string{regoJob, planJob}) {
		add(verify, "job %s の needs: は [%s, %s] に限ります", verifyJob, regoJob, planJob)
	}
	if n := lookup(verify, "if"); n == nil || n.Value != "${{ always() }}" {
		add(verify, "job %s の if: は ${{ always() }} に限ります（前の job が落ちても、ここで名指して落とす）", verifyJob)
	}
	violations = append(violations, checkJob(regoJob, rego, jobSpec(regoJob, runStep{run: runShard,
		env: map[string]string{"SHARD": "${{ matrix.shard }}/${{ strategy.job-total }}"}}))...)
	violations = append(violations, checkJob(verifyJob, verify, jobSpec(verifyJob, runStep{run: runVerify,
		env: map[string]string{"REPORTS": reportsTemp, "TF_POLICY_SHARDS": strconv.Itoa(shards), "REGO": "${{ needs." + regoJob + ".result }}", "PLAN": "${{ needs." + planJob + ".result }}"}}))...)

	return violations, nil
}

func scalars(seq *yaml.Node) []string {
	out := make([]string, 0, len(seq.Content))
	for _, c := range seq.Content {
		out = append(out, c.Value)
	}

	return out
}

// matrixShards は、shard の job の matrix の shard の値が 1 から N の並びであることを見て、N を返します。
func matrixShards(job *yaml.Node) (int, []string) {
	bad := []string{fmt.Sprintf("%s:%d: job %s の strategy.matrix.shard は 1 から本数までの並びに限ります", workflowFile, job.Line, regoJob)}
	strategy := lookup(job, "strategy")
	if strategy == nil || strategy.Kind != yaml.MappingNode {
		return 0, bad
	}
	matrix := lookup(strategy, "matrix")
	if matrix == nil || matrix.Kind != yaml.MappingNode || !slices.Equal(keys(matrix), []string{"shard"}) {
		return 0, bad
	}
	seq := lookup(matrix, "shard")
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 {
		return 0, bad
	}
	for i, c := range seq.Content {
		if c.Value != strconv.Itoa(i+1) {
			return 0, bad
		}
	}

	return len(seq.Content), nil
}

// checkJob は、job の鍵と step を見ます。step は want の種類の並びにちょうど一致し、各 step は決めた action（外部は
// `<名前>@` の接頭辞、ローカルはパスの完全一致）と入力、run: の step は条件を持たず決めた env でなければならない。
func checkJob(id string, job *yaml.Node, want []stepSpec) []string {
	var violations []string
	add := func(n *yaml.Node, format string, args ...any) {
		violations = append(violations, fmt.Sprintf("%s:%d: ", workflowFile, n.Line)+fmt.Sprintf(format, args...))
	}
	for i, k := range keys(job) {
		if !slices.Contains(jobKeys[id], k) {
			add(job.Content[2*i], "job %s の %s: は置けません", id, k)
		}
	}
	steps := lookup(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		add(job, "job %s の steps を読めません", id)

		return violations
	}
	if len(steps.Content) != len(want) {
		add(steps, "job %s の step は %d 個に限ります（あったもの: %d 個。並び: %s）", id, len(want), len(steps.Content), kinds(want))
	}
	for i, st := range steps.Content {
		if i >= len(want) {
			break
		}
		if st.Kind != yaml.MappingNode {
			add(st, "step を mapping として読めません")

			continue
		}
		violations = append(violations, checkStep(id, i, st, want[i])...)
	}

	return violations
}

// checkStep は、job の i 番目の step が spec に一致するかを見ます。
func checkStep(id string, i int, st *yaml.Node, spec stepSpec) []string {
	var violations []string
	add := func(format string, args ...any) {
		violations = append(violations, fmt.Sprintf("%s:%d: job %s の %d 番目の step（%s）: ", workflowFile, st.Line, id, i+1, spec.kind)+fmt.Sprintf(format, args...))
	}
	ks := keys(st)
	uses, run := lookup(st, "uses"), lookup(st, "run")
	recovery := strings.Join(harden.RecoveryScript(), "\n") + "\n"
	switch spec.kind {
	case kindRecovery:
		if uses != nil || run == nil || run.Value != recovery {
			add("生成器が描く再試行の準備の形ではありません")
		}
		violations = append(violations, unknownKeys(st, ks, recoveryKeys)...)
	case kindRun:
		if uses != nil || run == nil {
			add("run: の step ではありません")

			return violations
		}
		violations = append(violations, unknownKeys(st, ks, runKeys)...)
		if run.Kind != yaml.ScalarNode || strings.Contains(run.Value, "\n") {
			add("run: は1行に限ります")
		}
		env := map[string]string{}
		if e := lookup(st, "env"); e != nil {
			m, ok := scalarMap(e)
			if !ok {
				add("env: を読めません")
			}
			env = m
		}
		if run.Value != spec.run.run || len(env) != len(spec.run.env) || !mapsEqual(env, spec.run.env) {
			add("run: は %q（env は %v）に限ります（あったもの: %q、env %v）", spec.run.run, spec.run.env, run.Value, env)
		}
	default:
		if run != nil || uses == nil || !usesMatch(uses.Value, spec.uses) {
			add("%s に限ります", spec.uses)

			return violations
		}
		switch spec.kind {
		case kindUpload, kindDownload:
			violations = append(violations, unknownKeys(st, ks, artifactKeys)...)
			cond := lookup(st, "if")
			if spec.kind == kindDownload && cond != nil {
				add("if: は置けません（取得を飛ばさせない）")
			}
			if spec.kind == kindUpload && (cond == nil || cond.Value != hardenedAlways) {
				add("if: は %s に限ります", hardenedAlways)
			}
		case kindCheckout, kindMise:
			violations = append(violations, unknownKeys(st, ks, fixedKeys)...)
		default:
			violations = append(violations, unknownKeys(st, ks, usesKeys)...)
		}
		if spec.with != nil {
			with := map[string]string{}
			if w := lookup(st, "with"); w != nil {
				m, ok := scalarMap(w)
				if !ok {
					add("with: を読めません")
				}
				with = m
			}
			if len(with) != len(spec.with) || !mapsEqual(with, spec.with) {
				add("with: は %v に限ります（あったもの: %v）", spec.with, with)
			}
		}
	}

	return violations
}

// usesMatch は、uses: の値が want に当たるかを返します。ローカルの action（./ で始まる）はパスの完全一致、外部の
// action は `<名前>@` の接頭辞です。接頭辞で比べると、同じ接頭辞の別のローカルの action が通る。
func usesMatch(uses, want string) bool {
	if strings.HasPrefix(want, "./") {
		return uses == want
	}

	return strings.HasSuffix(want, "@") && strings.HasPrefix(uses, want)
}

func kinds(specs []stepSpec) string {
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		out = append(out, s.kind)
	}

	return strings.Join(out, " → ")
}

func unknownKeys(st *yaml.Node, ks, allowed []string) []string {
	var out []string
	for i, k := range ks {
		if !slices.Contains(allowed, k) {
			out = append(out, fmt.Sprintf("%s:%d: この step の %s: は使えません", workflowFile, st.Content[2*i].Line, k))
		}
	}

	return out
}

func mapsEqual(a, b map[string]string) bool {
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}

	return true
}
