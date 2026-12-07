package main

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// Codex が読む宣言の中身の検査です。ファイルが在ることだけを見ると、Codex が読み込めない（名前が無い、
// 名前がファイルと食い違う、UI の表示名が無い）宣言が緑で残ります。違反は文言で返し、呼び出し側が
// ファイルの位置を添えます。

const frontMatterFence = "---"

// agentKeys は、Codex のエージェントの宣言が空でない文字列で持たなければならないキーです。
var agentKeys = []string{"name", "description", "developer_instructions"}

// checkAgentDecl は、`.codex/agents/<name>.toml` の最上位のキーと値 values を検査し、違反の文言を返します。
func checkAgentDecl(name string, values map[string]tomlValue) []string {
	var problems []string
	for _, key := range agentKeys {
		v, ok := values[key]
		switch {
		case !ok:
			problems = append(problems, "エージェントの宣言に `"+key+"` がありません")
		case !v.isString || strings.TrimSpace(v.str) == "":
			problems = append(problems, "エージェントの宣言の `"+key+"` が空でない文字列ではありません")
		case key == "name" && v.str != name:
			problems = append(problems, "エージェントの宣言の `name` がファイル名と食い違います: `"+v.str+"`")
		}
	}
	return problems
}

// checkSkillFrontMatter は、Codex のスキル name の SKILL.md の front matter を検査し、違反の文言を返します。
// `name` がディレクトリ名と同じで、`description` が空でない文字列であることを求めます。
func checkSkillFrontMatter(name string, content []byte) []string {
	body, ok := frontMatter(content)
	if !ok {
		return []string{"`" + skillEntry + "` に front matter がありません"}
	}
	var m map[string]any
	if err := yaml.Unmarshal([]byte(body), &m); err != nil {
		return []string{"`" + skillEntry + "` の front matter を YAML として読めません: " + err.Error()}
	}
	var problems []string
	switch got, ok := stringField(m, "name"); {
	case !ok:
		problems = append(problems, "front matter の `name` が空でない文字列ではありません")
	case got != name:
		problems = append(problems, "front matter の `name` がディレクトリ名と食い違います: `"+got+"`")
	}
	if _, ok := stringField(m, "description"); !ok {
		problems = append(problems, "front matter の `description` が空でない文字列ではありません")
	}
	return problems
}

// checkSkillMeta は、Codex のスキルの agents/openai.yaml を検査し、違反の文言を返します。
// `interface` が mapping で、`display_name` と `short_description` が空でない文字列であることを求めます。
func checkSkillMeta(content []byte) []string {
	var m map[string]any
	if err := yaml.Unmarshal(content, &m); err != nil {
		return []string{"`" + codexSkillMeta + "` を YAML として読めません: " + err.Error()}
	}
	iface, ok := m["interface"].(map[string]any)
	if !ok {
		return []string{"`" + codexSkillMeta + "` の `interface` が mapping ではありません"}
	}
	var problems []string
	for _, key := range []string{"display_name", "short_description"} {
		if _, ok := stringField(iface, key); !ok {
			problems = append(problems, "`"+codexSkillMeta+"` の `interface."+key+"` が空でない文字列ではありません")
		}
	}
	return problems
}

// frontMatter は、1行目が `---` で、閉じの `---` の行を持つ文書の、その間の本文を返します。
// 無ければ false を返します。
func frontMatter(content []byte) (string, bool) {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	if len(lines) == 0 || lines[0] != frontMatterFence {
		return "", false
	}
	for i := 1; i < len(lines); i++ {
		if lines[i] == frontMatterFence {
			return strings.Join(lines[1:i], "\n"), true
		}
	}
	return "", false
}

// stringField は、m の key が空白だけでない文字列なら、その値と true を返します。
func stringField(m map[string]any, key string) (string, bool) {
	s, ok := m[key].(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", false
	}
	return s, true
}
