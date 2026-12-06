package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 2つの環境の置き場所。Codex のスキルとエージェントは Claude Code の側の意味上の移植であり、写しではない
// ので、本文の対応は見ない。見るのは、片方にだけ在るものが無いことである。
const (
	claudeAgentsDir = ".claude/agents"
	codexAgentsDir  = ".codex/agents"
	claudeAgentExt  = ".md"
	codexAgentExt   = ".toml"
	// codexSkillMeta は、Codex のスキルが SKILL.md と並べて持つ UI の宣言です。
	codexSkillMeta = "agents/openai.yaml"
)

// kind は、対の検査の対象の種類です。
type kind string

const (
	kindSkill kind = "スキル"
	kindAgent kind = "エージェント"
)

// subject は、対の検査の対象1つです。
type subject struct {
	kind kind
	name string
}

// platformOnly は、片方の環境にだけ在ってよいスキルとエージェントと、その理由です。
//
// 理由が空の項目と、対象がもう両方に在るか、どちらにも無い項目はゲートを落とします
// （ADR-0702 決定18）。例外は、それを要した事情が消えた日に、一緒に消えなければならない。
var platformOnly = map[subject]string{
	{kind: kindSkill, name: "sync-ai"}: "Claude から Codex への受け渡しを起動するスキルである。Codex の側からは受け渡しを起動できず、Codex へ移すと自分自身を呼ぶ形になる",
}

var (
	errEmptyReason    = xerrors.New("片方の環境にだけ在ってよい対象の理由が空です")
	errStaleExemption = xerrors.New("片方の環境にだけ在ってよい対象が、片方にだけ在る状態ではありません")
)

// pair は、1種類の対象の、2つの環境それぞれの名前の集合です。
type pair struct {
	claude map[string]bool
	codex  map[string]bool
}

// inventory は、2つの環境のスキルとエージェントです。
type inventory struct {
	skills pair
	agents pair
}

// collectInventory は、2つの環境のスキルとエージェントを集めます。
//
// エージェントが両方の環境で0件なら番兵で返します。置き場所の綴りが動いた日に、対の検査が何も見ずに
// 緑になるためです。片方だけ0件なのは、対の欠けとして checkParity が報告します。
func collectInventory(root string) (inventory, error) {
	var inv inventory
	var err error
	if inv.skills.claude, err = collectSkills(root, claudeTree.skillsDir); err != nil {
		return inv, err
	}
	if inv.skills.codex, err = collectSkills(root, codexTree.skillsDir); err != nil {
		return inv, err
	}
	if inv.agents.claude, err = collectAgents(root, claudeAgentsDir, claudeAgentExt); err != nil {
		return inv, err
	}
	if inv.agents.codex, err = collectAgents(root, codexAgentsDir, codexAgentExt); err != nil {
		return inv, err
	}
	if len(inv.agents.claude) == 0 && len(inv.agents.codex) == 0 {
		return inv, xerrors.Wrapf(errNoAgent, "%s / %s", claudeAgentsDir, codexAgentsDir)
	}
	return inv, nil
}

// collectAgents は、dir の直下の ext を持つファイルの名前を、拡張子を落として集めます。
// dir が無ければ空の集合を返します（もう片方の環境と比べたときに、対の欠けとして現れる）。
func collectAgents(root, dir, ext string) (map[string]bool, error) {
	agents := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if errors.Is(err, fs.ErrNotExist) {
		return agents, nil
	}
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の読み取り", dir)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ext) {
			continue
		}
		agents[strings.TrimSuffix(e.Name(), ext)] = true
	}
	return agents, nil
}

// checkParity は、片方の環境にだけ在るスキルとエージェントを違反として返します。
//
// 例外の表の不備（理由が空、対象がもう片方にだけ在る状態でない）はエラーとして返します ——
// 文書の違反ではなく、ゲート自身の宣言の誤りであるためです。
func checkParity(inv inventory, exemptions map[subject]string) ([]lintreport.Finding, error) {
	var errs []error
	for _, s := range sortedSubjects(exemptions) {
		if strings.TrimSpace(exemptions[s]) == "" {
			errs = append(errs, xerrors.Wrapf(errEmptyReason, "%s %s", s.kind, s.name))
		}
		p := inv.pairOf(s.kind)
		if p.claude[s.name] == p.codex[s.name] {
			errs = append(errs, xerrors.Wrapf(errStaleExemption, "%s %s", s.kind, s.name))
		}
	}
	if err := xerrors.Join(errs...); err != nil {
		return nil, err
	}

	var findings []lintreport.Finding
	for _, c := range []struct {
		kind              kind
		claudeAt, codexAt func(string) string
	}{
		{kindSkill, func(n string) string { return claudeTree.skillsDir + "/" + n + "/" }, func(n string) string { return codexTree.skillsDir + "/" + n + "/" }},
		{kindAgent, func(n string) string { return claudeAgentsDir + "/" + n + claudeAgentExt }, func(n string) string { return codexAgentsDir + "/" + n + codexAgentExt }},
	} {
		p := inv.pairOf(c.kind)
		for _, name := range sortedUnion(p.claude, p.codex) {
			if p.claude[name] == p.codex[name] {
				continue
			}
			if _, ok := exemptions[subject{c.kind, name}]; ok {
				continue
			}
			have, missing := c.claudeAt(name), c.codexAt(name)
			if p.codex[name] {
				have, missing = missing, have
			}
			findings = append(findings, lintreport.Finding{
				File:    have,
				Message: fmt.Sprintf("%sの対がありません: `%s`", c.kind, missing),
			})
		}
	}
	return findings, nil
}

func (inv inventory) pairOf(k kind) pair {
	if k == kindAgent {
		return inv.agents
	}
	return inv.skills
}

// checkCodexLayout は、Codex のスキルが SKILL.md と agents/openai.yaml の両方を持ち、それぞれが Codex の
// 読む宣言（SKILL.md の front matter、openai.yaml の interface）を持つかを検査します。
func checkCodexLayout(root string, skills map[string]bool) ([]lintreport.Finding, error) {
	var findings []lintreport.Finding
	for _, name := range sortedUnion(skills, nil) {
		dir := codexTree.skillsDir + "/" + name
		for _, want := range []string{skillEntry, codexSkillMeta} {
			path := filepath.Join(root, filepath.FromSlash(dir), filepath.FromSlash(want))
			info, err := os.Stat(path)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				findings = append(findings, lintreport.Finding{File: dir + "/", Message: "Codex のスキルに `" + want + "` がありません"})
				continue
			case err != nil:
				return nil, xerrors.Wrapf(err, "%s/%s の読み取り", dir, want)
			case !info.Mode().IsRegular():
				findings = append(findings, lintreport.Finding{File: dir + "/", Message: "Codex のスキルの `" + want + "` が通常のファイルではありません"})
				continue
			}
			content, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				return nil, xerrors.Wrapf(err, "%s/%s の読み取り", dir, want)
			}
			var problems []string
			if want == skillEntry {
				problems = checkSkillFrontMatter(name, content)
			} else {
				problems = checkSkillMeta(content)
			}
			for _, p := range problems {
				findings = append(findings, lintreport.Finding{File: dir + "/" + want, Message: p})
			}
		}
	}
	return findings, nil
}

// checkAgentFiles は、Codex のエージェントの宣言がすべて TOML として読め、Codex が読むキーを持つかを
// 検査します。TOML として読めないものはエラー、読めてキーが欠けるものは違反として返します。
func checkAgentFiles(root string, agents map[string]bool) ([]lintreport.Finding, error) {
	var findings []lintreport.Finding
	for _, name := range sortedUnion(agents, nil) {
		file := codexAgentsDir + "/" + name + codexAgentExt
		content, err := os.ReadFile(filepath.Clean(filepath.Join(root, filepath.FromSlash(file))))
		if err != nil {
			return nil, xerrors.Wrapf(err, "%s の読み取り", file)
		}
		values, err := parseTOML(content)
		if err != nil {
			return nil, xerrors.Wrapf(err, "%s", file)
		}
		for _, p := range checkAgentDecl(name, values) {
			findings = append(findings, lintreport.Finding{File: file, Message: p})
		}
	}
	return findings, nil
}

// sortedUnion は、2つの集合の和を並べ替えて返します。
func sortedUnion(a, b map[string]bool) []string {
	seen := map[string]bool{}
	for _, m := range []map[string]bool{a, b} {
		for k := range m {
			seen[k] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortedSubjects は、例外の表の対象を種類、次に名前の順で返します。報告の順を実行ごとに揃えるためです。
func sortedSubjects(m map[subject]string) []subject {
	out := make([]subject, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].name < out[j].name
	})
	return out
}
