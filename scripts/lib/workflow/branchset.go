package workflow

import (
	"regexp"
	"strings"
)

// 印 `# branch-set: <集合>` を if: の行に置ける集合。生成する項の形は集合ごとに1つである。
const (
	// SetDeploy は、デプロイブランチの集合。if: の行では [ContainsSet] の項を生成する。
	SetDeploy = "deploy"
	// SetLines は、線の接頭辞の集合。if: の行では [PrefixGroup] の項を生成する。
	SetLines = "lines"
)

// SetDeployEnv は、env を持つデプロイブランチの集合。印は if: の行ではなく on.pull_request の branches の行に置く。
const SetDeployEnv = "deploy-env"

// GeneratedRefPaths は、[RefContext] の github の下のパス。
var GeneratedRefPaths = []string{
	"ref_name", "ref", "base_ref", "head_ref", "event.ref", "event.pull_request.base.ref", "event.pull_request.head.ref",
	"event.workflow_run.head_branch",
}

var (
	// SetMarker は、生成する行の印。行末のコメントとして置く。1つ目の部分一致が集合の名前である。
	SetMarker = regexp.MustCompile(`#\s*branch-set:\s*(\S+)\s*$`)
	// refContext は RefContext の式です。ContainsSet と PrefixGroup も同じ式を埋め込む。
	refContext = `(?i:github\.(?:` + strings.ReplaceAll(strings.Join(GeneratedRefPaths, "|"), ".", `\.`) + `))\b`
	// RefContext は、生成する項が名指せる ref の context。Actions の式は context と property の名前の大文字小文字を
	// 区別しないので、ここも区別しない。
	RefContext = regexp.MustCompile(refContext)
	// ContainsSet は、完全一致の集合を名指す項 contains(fromJSON('[...]'), <ref>)。1つ目の部分一致が配列の字面、
	// 2つ目が ref の context である。
	ContainsSet = regexp.MustCompile(`contains\(fromJSON\('(\[[^']*\])'\),\s*(` + refContext + `)\)`)
	// PrefixGroup は、前方一致の集合を名指す項 (startsWith(<ref>, '<prefix>') || ...)。
	PrefixGroup = regexp.MustCompile(`\(startsWith\((` + refContext + `),\s*'[^']*'\)(?:\s*\|\|\s*startsWith\((?:` + refContext + `),\s*'[^']*'\))*\)`)
)

// StripComment は、YAML の1行をコードと行末のコメント（空白と `#` から始まる部分）へ分けます。引用符の中の
// `#` はコメントにしない。二重引用符の中の `\` は次の1文字をエスケープする。
func StripComment(line string) (code, comment string) {
	var (
		quote   rune
		escaped bool
	)
	for i, r := range line {
		switch {
		case escaped:
			escaped = false
		case quote == '"' && r == '\\':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			j := i
			for j > 0 && (line[j-1] == ' ' || line[j-1] == '\t') {
				j--
			}
			return line[:j], line[j:]
		}
	}
	return line, ""
}

// WithoutGenerated は、印 set の if: の値から、生成した項を `true` に置き換えた値を返します。生成した項は
// 宣言が所有するので、手書きの部分だけを読む読み手はこれを通す。set が if: の行に置けない集合なら value を
// そのまま返す。
func WithoutGenerated(value, set string) string {
	switch set {
	case SetDeploy:
		return ContainsSet.ReplaceAllString(value, "true")
	case SetLines:
		return PrefixGroup.ReplaceAllString(value, "true")
	}
	return value
}
