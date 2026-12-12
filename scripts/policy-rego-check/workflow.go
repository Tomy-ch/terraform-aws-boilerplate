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
	// 相対なので、../ でリポジトリ直下の tmp/bin に置く。
	buildCheck   = "go -C scripts build -o ../tmp/bin/policy-rego-check ./policy-rego-check"
	runCheck     = "./tmp/bin/policy-rego-check"
	buildCommand = "go -C scripts build -o ../tmp/bin/policy-rego ./policy-rego"
	runShard     = `./tmp/bin/policy-rego shard -shard "$SHARD"`
	runVerify    = `./tmp/bin/policy-rego verify -shards "$TF_POLICY_SHARDS" -rego-result "$REGO" -plan-result "$PLAN"`
)

var (
	// topKeys・jobKeys は、workflow と2つの job が持ってよい鍵です。env・defaults・container は、run: の起動や道具の
	// 解決を変えうるので置けない。
	topKeys = []string{"name", "run-name", "on", "permissions", "concurrency", "jobs"}
	jobKeys = map[string][]string{
		regoJob:   {"name", "runs-on", "timeout-minutes", "permissions", "strategy", "steps"},
		verifyJob: {"needs", "if", "runs-on", "timeout-minutes", "permissions", "steps"},
	}
	// jobUses は、job ごとに置いてよい action です（uses: の値の接頭辞）。
	jobUses = map[string][]string{
		regoJob:   {"bullfrogsec/bullfrog@", "actions/checkout@", "./.github/actions/setup-mise", "actions/upload-artifact@"},
		verifyJob: {"bullfrogsec/bullfrog@", "actions/checkout@", "./.github/actions/setup-mise", "actions/download-artifact@"},
	}
	usesKeys     = []string{"name", "id", "uses", "with", "if", "continue-on-error", "timeout-minutes"}
	recoveryKeys = []string{"name", "if", "continue-on-error", "timeout-minutes", "run"}
	runKeys      = []string{"name", "run", "env"}
)

// runStep は、run: の step の期待です。env はちょうどこの組でなければならない。
type runStep struct {
	run string
	env map[string]string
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
	common := []runStep{{run: buildCheck}, {run: runCheck}, {run: buildCommand}}
	violations = append(violations, checkJob(regoJob, rego, append(slices.Clone(common), runStep{run: runShard,
		env: map[string]string{"SHARD": "${{ matrix.shard }}/${{ strategy.job-total }}"}}))...)
	violations = append(violations, checkJob(verifyJob, verify, append(slices.Clone(common), runStep{run: runVerify,
		env: map[string]string{"TF_POLICY_SHARDS": strconv.Itoa(shards), "REGO": "${{ needs." + regoJob + ".result }}", "PLAN": "${{ needs." + planJob + ".result }}"}}))...)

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

// checkJob は、job の鍵と step を見ます。uses: の step は決めた action だけ、hardening の再試行は生成器が描く形だけ、
// run: の step は条件を持たず、決めた env で、want の並びにちょうど一致しなければならない。
func checkJob(id string, job *yaml.Node, want []runStep) []string {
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
	recovery := strings.Join(harden.RecoveryScript(), "\n") + "\n"
	var got []runStep
	for _, st := range steps.Content {
		if st.Kind != yaml.MappingNode {
			add(st, "step を mapping として読めません")

			continue
		}
		ks := keys(st)
		uses, run := lookup(st, "uses"), lookup(st, "run")
		switch {
		case uses != nil && run == nil:
			if !slices.ContainsFunc(jobUses[id], func(p string) bool { return strings.HasPrefix(uses.Value, p) }) {
				add(st, "job %s に %s は置けません", id, uses.Value)
			}
			violations = append(violations, unknownKeys(st, ks, usesKeys)...)
		case run != nil && uses == nil && run.Value == recovery:
			violations = append(violations, unknownKeys(st, ks, recoveryKeys)...)
		case run != nil && uses == nil:
			violations = append(violations, unknownKeys(st, ks, runKeys)...)
			if run.Kind != yaml.ScalarNode || strings.Contains(run.Value, "\n") {
				add(st, "run: は1行に限ります")
			}
			env := map[string]string{}
			if e := lookup(st, "env"); e != nil {
				m, ok := scalarMap(e)
				if !ok {
					add(st, "env: を読めません")
				}
				env = m
			}
			got = append(got, runStep{run: run.Value, env: env})
		default:
			add(st, "step は uses: と run: のどちらか1つを持ちます")
		}
	}
	if !slices.EqualFunc(got, want, func(a, b runStep) bool {
		return a.run == b.run && len(a.env) == len(b.env) && mapsEqual(a.env, b.env)
	}) {
		add(steps, "job %s の run: は %q の並び（決めた env だけ）に限ります（あったもの: %q）", id, runs(want), runs(got))
	}

	return violations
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

func runs(steps []runStep) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.run)
	}

	return out
}
