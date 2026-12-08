package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// リポジトリの中の、宣言と、それと突き合わせる正本の置き場。
const (
	declarationsDir = "scripts/replica-test/expected"
	policyDeclFile  = "conftest/plan/decl.json"
	pendingFile     = "scripts/replica-test/pending-usecases.json"
	versionsUsecase = "state-backend"
)

// 検証の中身の段の呼び出しの引数の形。シェルの変数は、CI_TEST が段の前に置くもの（run・region）に限る（レシピは set -u なので、
// 無い名前の展開でシェルが止まり、後片付けの段まで飛ぶ）。値は、引用した変数・make の変数・make の abspath・字面の語のどれかで、
// 引数は flag・`=` で値を結んだ flag・値のどれか。
const (
	probeValue = `(?:"\$\$(?:run|region)"|\$\([A-Z][A-Z0-9_]*\)|\$\(abspath (?:[a-z0-9/.-]|\$\([0-9]\))+\)|[a-z0-9][a-z0-9/._-]*)`
	probeArg   = `(?:-[a-z][a-z-]*(?:=` + probeValue + `)?|` + probeValue + `)`
)

const (
	probeDefine     = "CI_TEST_PROBES_"
	postProbeDefine = "CI_TEST_POST_PROBES_"
)

// probeLinePattern は、ci.mk の検証の中身の段の呼び出しの1行（継続の `\` を除く）。段を1つだけ呼び、共通の引数（`$$common`）に
// probeArg の形の引数だけを続け、失敗を `|| true;` で受ける形に限る。
var probeLinePattern = regexp.MustCompile(`^\s*\$\$pb ([a-z][a-z0-9-]*) \$\$common(?: ` + probeArg + `)* \|\| true;$`)

// kindPin は、1つの種類の、資源の数と消し方。
type kindPin struct {
	count  int
	delete string
}

// stateBackend は、state-backend の宣言の、fixture と検証の中身が前提にする値。宣言と fixture が同じ種類を落とす、版の残る
// Bucket で destroy が止まることの確かめを外す、消し方を変える、project の上限を広げる、といった宣言の書き換えは、列挙・
// 照合・検証の段を、赤にせずに減らす。そのため正本をここに持ち、実物の宣言と照らす。
var stateBackend = struct {
	projectMaxLength int
	fixtureVars      []string
	kinds            map[string]kindPin
	residue          []replica.Residue
	probes           []string
}{
	projectMaxLength: 16,
	fixtureVars:      []string{replica.FixtureVarIntegrationRoleARN, replica.FixtureVarPermissionsBoundaryARN},
	kinds: map[string]kindPin{
		"s3-bucket": {3, replica.DeleteNuke}, "kms-key": {2, replica.DeleteSchedule},
		"kms-alias": {2, replica.DeleteNuke}, "iam-role": {4, replica.DeleteNuke},
	},
	residue: []replica.Residue{{Kind: keyKind, State: "PendingDeletion", DeletionAfterDays: 30, ToleranceHours: 24}},
	probes:  []string{"backend-write", "e2e", "deny"},
}

// declarations は、リポジトリ -repo の期待残存の宣言の全部を読み、宣言どうしと、ほかの正本との食い違いを確かめます
// （写しと正本のずれの検査）。aws も terraform も起動しない。
//
//   - 宣言が1件も無いか、置き場に .json の宣言でないものが在るか、読めない宣言が在れば、判定できない（2）
//   - file の名前は `<usecase>.json`
//   - 接頭辞は、互いに同じでも前方一致でもない（短いほうの複製の project の形が、長いほうの run の名前を受ける）
//   - 接頭辞は、IAM の文を組む表の写し（Policy Test の宣言の replica_usecases）と、usecase ごとに同じ。表に在って宣言の無い
//     usecase は、期限つきの名指しの一覧（pendingFile）に在るものだけを受ける
//   - usecase の集合は、ci.mk の検証の入口の usecase の集合と同じ。消す種類を宣言する usecase の集合は、掃除の入口の usecase の集合と同じ
//   - usecase の検証の fixture の directory が在り、宣言が名指す output を、その fixture がすべて宣言している
//   - その fixture の variable の集合は、project と、宣言の fixture_vars とちょうど同じ
//   - ci.mk の `CI_TEST_PROBES_<usecase>` が呼ぶ段は、宣言の probes と同じ名前で同じ順。検証の中身の binary の directory が在る
//   - ci.mk の `CI_TEST_POST_PROBES_<usecase>` が呼ぶ段は、宣言の post_probes と同じ名前で同じ順。後の段を持たない usecase は define を持たない
//   - ci.mk の `CI_TEST` は、前の段を drift と destroy の間で、後の段を最後の destroy と residue の間で呼ぶ
//   - 版を消す destroy の3段を宣言できるのは state-backend だけ（記録が無いときに run の接頭辞の Bucket を列挙して消す段）
//   - state-backend の宣言は、stateBackend の値（project の上限、fixture の入力、種類ごとの数と消し方、期待残存、検証の段、destroy の3段）を持つ
func (j *job) declarations() error {
	dir := filepath.Join(j.o.repo, declarationsDir)

	entries, err := j.d.readDir(dir)
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "期待残存の宣言の置き場を読めません")
	}

	var decls []declaration

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			return xerrors.Wrap(replica.ErrPrecondition, "期待残存の宣言の置き場に、.json の宣言でないものが在ります")
		}

		d, err := readDeclaration(j.d.readFile, filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}

		if e.Name() != d.Usecase+".json" {
			j.r.Fail("宣言の file の名前が <usecase>.json でない: " + d.Usecase)
		}

		decls = append(decls, d)
	}

	if len(decls) == 0 {
		return xerrors.Wrap(replica.ErrPrecondition, "期待残存の宣言が1件もありません")
	}

	if a, b := replica.PrefixCollision(decls); a != "" {
		j.r.Fail("宣言の接頭辞が、同じか、片方が他方の前方一致: " + a + " と " + b)
	}

	prefixes := map[string]string{}

	for _, d := range decls {
		prefixes[d.Usecase] = d.NamePrefix

		j.checkDeclaration(d)
	}

	j.checkRecipe()
	j.checkPostDefines(decls)

	if err := j.checkPolicyPrefixes(prefixes); err != nil {
		return err
	}

	if err := j.checkEntries(decls); err != nil {
		return err
	}

	if j.r.Result() == nil {
		j.r.OK("期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: " + strings.Join(slices.Sorted(maps.Keys(prefixes)), " "))
	}

	return nil
}

// checkDeclaration は、1つの宣言について、fixture の output、検証の中身の段の呼び出し、destroy の段、state-backend の値を確かめます。
func (j *job) checkDeclaration(d declaration) {
	j.checkFixture(d)
	j.checkProbeLines(d)
	j.checkPostProbeLines(d)

	if d.Usecase != versionsUsecase {
		if d.DestroysVersions() {
			j.r.Fail("版を消す destroy の3段を宣言できるのは " + versionsUsecase + " だけ: " + d.Usecase)
		}

		return
	}

	kinds := map[string]kindPin{}
	for kind, kd := range d.Kinds {
		kinds[kind] = kindPin{d.Count(kind), kd.Delete}
	}

	if d.ProjectMaxLength != stateBackend.projectMaxLength || !sameSet(d.FixtureVars, stateBackend.fixtureVars) || !maps.Equal(kinds, stateBackend.kinds) ||
		!slices.Equal(d.Residue, stateBackend.residue) || !slices.Equal(d.Probes, stateBackend.probes) || !d.DestroysVersions() {
		j.r.Fail("state-backend の宣言が、driver の持つ値（project の上限 16、fixture の入力 2、Bucket 3・鍵 2・alias 2・role 4 とその消し方、鍵の期待残存、検証の3段、destroy の3段）と違う")
	}
}

// checkProbeLines は、ci.mk の `define CI_TEST_PROBES_<usecase>` が呼ぶ検証の中身の段が、宣言の probes と同じ名前で同じ順で
// あることと、検証の中身の binary の directory（scripts/replica-probe-<usecase>）が在ることを確かめます。define を読めないか
// （probeCalls）、段を1つも呼ばなければ NG にする（段を呼ばない入口は、検証の中身を1つも確かめない）。
func (j *job) checkProbeLines(d declaration) {
	if _, err := j.d.readDir(filepath.Join(j.o.repo, "scripts", "replica-probe-"+d.Usecase)); err != nil {
		j.r.Fail("usecase の検証の中身の binary（scripts/replica-probe-<usecase>）が無い: " + d.Usecase)
	}

	raw, err := j.d.readFile(filepath.Join(j.o.repo, cientry.Makefile))
	if err != nil {
		j.r.Fail("ci.mk を読めない: " + d.Usecase)

		return
	}

	called, ok := probeCalls(string(raw), probeDefine+d.Usecase)

	switch {
	case !ok:
		j.r.Fail("ci.mk の CI_TEST_PROBES_<usecase> の define を読めない（ちょうど1つで endef で閉じ、どの行も段を1つだけ呼ぶ形にする）: " + d.Usecase)
	case !slices.Equal(called, d.Probes):
		j.r.Fail("ci.mk の CI_TEST_PROBES_<usecase> が呼ぶ段が、宣言の probes と違う: " + d.Usecase)
	}
}

// checkPostProbeLines は、ci.mk の `define CI_TEST_POST_PROBES_<usecase>` が呼ぶ段が、宣言の post_probes と同じ名前で同じ順で
// あることを確かめます。後の段を持たない usecase は、コメントのほかに、その名前を ci.mk に持たない（段を呼ばない define も置かない）。
func (j *job) checkPostProbeLines(d declaration) {
	raw, err := j.d.readFile(filepath.Join(j.o.repo, cientry.Makefile))
	if err != nil {
		j.r.Fail("ci.mk を読めない: " + d.Usecase)

		return
	}

	const differs = "ci.mk の CI_TEST_POST_PROBES_<usecase> が呼ぶ段が、宣言の post_probes と違う（持たない usecase は define を置かない）: "

	name := postProbeDefine + d.Usecase

	if len(d.PostProbes) == 0 {
		mention := mentionPattern(name)

		for line := range strings.SplitSeq(string(raw), "\n") {
			if mention.MatchString(stripMakeComment(line)) {
				j.r.Fail(differs + d.Usecase)

				return
			}
		}

		return
	}

	if called, ok := probeCalls(string(raw), name); !ok || !slices.Equal(called, d.PostProbes) {
		j.r.Fail(differs + d.Usecase)
	}
}

func (j *job) checkRecipe() {
	raw, err := j.d.readFile(filepath.Join(j.o.repo, cientry.Makefile))
	if err != nil {
		j.r.Fail("ci.mk を読めない")

		return
	}

	fixed, stray := recipeFixed(string(raw))
	if !fixed {
		j.r.Fail("ci.mk の define CI_TEST が1つでないか、その本文が決まった字面（scripts/replica-test の recipeBody）と違う")
	}

	for _, line := range stray {
		j.r.Fail("ci.mk の define CI_TEST の本文の外に、$(call CI_TEST, の呼び出しのほかの CI_TEST が在る: " + line)
	}
}

// postDefineName は、ci.mk の、usecase の名前を続けた後の段の define の名前。CI_TEST の本体の `$(2)` を続けた呼び出しには当たらない。
var postDefineName = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])` + regexp.QuoteMeta(postProbeDefine) + `([A-Za-z0-9_.-]+)`)

// checkPostDefines は、ci.mk が名指す `CI_TEST_POST_PROBES_<usecase>` の usecase が、どれも、後の段を宣言する usecase であることを
// 確かめます。checkPostProbeLines は宣言の在る usecase しか見ないので、宣言のまだ無い usecase と、綴りの違う名前の define は、
// ここが落とす。
func (j *job) checkPostDefines(decls []declaration) {
	raw, err := j.d.readFile(filepath.Join(j.o.repo, cientry.Makefile))
	if err != nil {
		j.r.Fail("ci.mk を読めない")

		return
	}

	declared := map[string]bool{}

	for _, d := range decls {
		declared[d.Usecase] = len(d.PostProbes) > 0
	}

	stray := map[string]bool{}

	for line := range strings.SplitSeq(string(raw), "\n") {
		for _, m := range postDefineName.FindAllStringSubmatch(stripMakeComment(line), -1) {
			if !declared[m[1]] {
				stray[m[1]] = true
			}
		}
	}

	for _, u := range slices.Sorted(maps.Keys(stray)) {
		if _, known := declared[u]; known {
			continue // 宣言の在る usecase は、checkPostProbeLines が同じことを usecase ごとに出す。
		}

		j.r.Fail("ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: " + u)
	}
}

// recipeBody は、ci.mk の `define CI_TEST` の本文。段の順（宣言に在る段は Declaration.Steps と同じ順。宣言に無い版を消す段は、driver が
// 何もせずに戻る）と、段の失敗を verdict まで運んで verdict の終了コードで終わる形を、字面ごと固定する。本文を変えるときは、
// ここも同じ字面に変える。
const recipeBody = `@mkdir -p "$(call CI_TEST_WORK,$(1),$(2))"
@$(call BUILD_SCRIPT_HOST,replica-test)
@$(call BUILD_SCRIPT_HOST,replica-probe-$(2))
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$(1)")); \
	run=$$(./$(SCRIPT_BIN)/replica-test project -decl "$(call CI_TEST_DECL,$(2))" -work "$(call CI_TEST_WORK,$(1),$(2))"); \
	rt="env $$unset_env AWS_PROFILE=$(TF_LOCAL_PROFILE) AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/replica-test"; \
	pb="env $$unset_env AWS_PROFILE=$(TF_LOCAL_PROFILE) AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/replica-probe-$(2)"; \
	common="-decl $(call CI_TEST_DECL,$(2)) -run $$run -work $(call CI_TEST_WORK,$(1),$(2))"; \
	fixture="-fixture $(abspath usecases/$(2)/tests/integration/replica)"; \
	role="-role-arn arn:aws:iam::$$CI_ACCOUNT_ID:role/$(TF_LOCAL_PROFILE)"; \
	$$rt apply $$common -region "$$region" $$fixture -lock $(abspath usecases/$(2)/reference/.terraform.lock.hcl) $$role || true; \
	$$rt present $$common -region "$$region" || true; \
	$$rt drift $$common -region "$$region" $$fixture $$role || true; \
	$(call CI_TEST_PROBES_$(2),$(1),$(2)) \
	$$rt destroy $$common -region "$$region" $$fixture $$role -expect not-empty || true; \
	$$rt empty-versions $$common -region "$$region" || true; \
	$$rt destroy $$common -region "$$region" $$fixture $$role -expect clean || true; \
	$(call CI_TEST_POST_PROBES_$(2),$(1),$(2)) \
	$$rt residue $$common -region "$$region" || true; \
	./$(SCRIPT_BIN)/replica-test verdict -decl "$(call CI_TEST_DECL,$(2))" -work $(call CI_TEST_WORK,$(1),$(2))`

// recipeMention は、make の名前 CI_TEST そのもの（CI_TEST_WORK などの、より長い名前でない）に当たる。
var recipeMention = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])CI_TEST(?:$|[^A-Za-z0-9_.-])`)

// recipeFixed は、ci.mk の中身 mk の `define CI_TEST` が1つだけで、その本文が recipeBody と同じ字面かを返します。stray は、本文の外で
// CI_TEST の名前が `$(call CI_TEST,` のほかに現れる行（make は後の定義・解除・代入を使う）。本文の外は、継続の `\` でつないでから
// コメントを除く。recipe の行（タブで始まる行）の `#` は make のコメントでないので、除かない。
func recipeFixed(mk string) (fixed bool, stray []string) {
	var body, outside []string

	defs, in, joined := 0, false, ""

	for line := range strings.SplitSeq(mk, "\n") {
		switch {
		case in && line == "endef":
			in = false
		case in:
			body = append(body, line)
		case joined == "" && line == "define CI_TEST":
			defs++
			in = true
		default:
			rest, more := strings.CutSuffix(line, "\\")
			joined += rest

			if more {
				joined += " "

				continue
			}

			outside = append(outside, joined)
			joined = ""
		}
	}

	for _, line := range append(outside, joined) {
		if !strings.HasPrefix(line, "\t") {
			line = stripMakeComment(line)
		}

		if recipeMention.MatchString(strings.ReplaceAll(line, "$(call CI_TEST,", "")) {
			stray = append(stray, strings.TrimSpace(line))
		}
	}

	return defs == 1 && !in && strings.Join(body, "\n") == recipeBody, stray
}

// mentionPattern は、make の名前 name の直後が、名前の続きの字（英小文字・数字・`-`）でない箇所に当たる形を返します。
func mentionPattern(name string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(name) + `(?:[^a-z0-9-]|$)`)
}

// probeCalls は、ci.mk の中身 mk から、名前 name の define が呼ぶ段を、行の順に返します。define がちょうど1つで endef で閉じ、
// 本文の最後の行のほかは継続の `\` で終わり、どの行も probeLinePattern に当たれば true を返す。
// make は同じ名前の後の定義を使うので、名前を持つ行は、コメントのほかは define の行だけにする。
func probeCalls(mk, name string) ([]string, bool) {
	const continued = " \\"

	mention := mentionPattern(name)

	var body []string

	defs, in := 0, false

	for line := range strings.SplitSeq(mk, "\n") {
		code := stripMakeComment(line)

		switch {
		case in && line == "endef":
			in = false
		case in:
			body = append(body, line)
		case line == "define "+name:
			defs++
			in = true
		case mention.MatchString(code):
			return nil, false
		}
	}

	if defs != 1 || in {
		return nil, false
	}

	called := make([]string, 0, len(body))

	for i, line := range body {
		call, more := strings.CutSuffix(line, continued)

		m := probeLinePattern.FindStringSubmatch(call)
		if m == nil || more != (i < len(body)-1) {
			return nil, false
		}

		called = append(called, m[1])
	}

	return called, true
}

// stripMakeComment は、make の行から、コメント（奇数本の `\` でエスケープしていない最初の `#` から後）を外して返します。
func stripMakeComment(line string) string {
	for i := range len(line) {
		if line[i] != '#' {
			continue
		}

		if escapes := i - len(strings.TrimRight(line[:i], `\`)); escapes%2 == 0 {
			return line[:i]
		}
	}

	return line
}

// checkFixture は、usecase の検証の fixture の directory が在り、宣言が名指す output を、その fixture の .tf がすべて宣言している
// ことと、fixture の variable の集合が、project と宣言の fixture_vars とちょうど同じことを確かめます（宣言の名前の誤りを、
// 実環境の apply より前に拾う。driver は、宣言の fixture_vars の -var だけを渡し、渡さない variable は入力を待たずに落ちる）。
// .tf は HCL として解釈し、最上位の、label が1つの output と variable の block だけを数える。解釈できない .tf は NG にする。
// 名前が .tf.json で終わる file が在れば NG にする（Terraform は読むが、ここは数えない）。
func (j *job) checkFixture(d declaration) {
	dir := filepath.Join(j.o.repo, "usecases", d.Usecase, "tests", "integration", "replica")

	entries, err := j.d.readDir(dir)
	if err != nil {
		j.r.Fail("usecase の検証の fixture（usecases/<usecase>/tests/integration/replica）が無い: " + d.Usecase)

		return
	}

	declared, variables := map[string]bool{}, []string{}

	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tf.json") {
			j.r.Fail("usecase の検証の fixture が .tf.json を持つ（variable と output を数えられない）: " + d.Usecase)

			return
		}

		if e.IsDir() || !loadedByTerraform(e.Name()) {
			continue
		}

		raw, err := j.d.readFile(filepath.Join(dir, e.Name()))
		if err != nil {
			j.r.Fail("usecase の検証の fixture の .tf を読めない: " + d.Usecase)

			return
		}

		f, diags := hclsyntax.ParseConfig(raw, e.Name(), hcl.InitialPos)
		if diags.HasErrors() {
			j.r.Fail("usecase の検証の fixture の .tf を解釈できない: " + d.Usecase)

			return
		}

		// ParseConfig の body は常に *hclsyntax.Body です。
		for _, b := range f.Body.(*hclsyntax.Body).Blocks {
			if b.Type == "output" && len(b.Labels) == 1 {
				declared[b.Labels[0]] = true
			}

			if b.Type == "variable" && len(b.Labels) == 1 {
				variables = append(variables, b.Labels[0])
			}
		}
	}

	for _, name := range d.Outputs() {
		if !declared[name] {
			j.r.Fail("宣言が名指す output を、検証の fixture が宣言していない: " + d.Usecase)

			return
		}
	}

	wanted := append([]string{"project"}, d.FixtureVars...)

	for _, name := range wanted {
		if !slices.Contains(variables, name) {
			j.r.Fail("project か、宣言の fixture_vars の variable を、検証の fixture が宣言していない: " + d.Usecase)

			return
		}
	}

	for _, name := range variables {
		if !slices.Contains(wanted, name) {
			j.r.Fail("検証の fixture が、project と宣言の fixture_vars のほかの variable を宣言している: " + d.Usecase)

			return
		}
	}
}

// sameSet は、a と b が、順を問わず同じ要素を持つかを返します。
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// loadedByTerraform は、directory の中の名前 name の file を、Terraform が module の設定として読むかを返します。
// 名前が . で始まる file、~ で終わる file、# で囲まれた file は、接尾辞が .tf でも読まれない。
func loadedByTerraform(name string) bool {
	ignored := strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || (strings.HasPrefix(name, "#") && strings.HasSuffix(name, "#"))

	return strings.HasSuffix(name, ".tf") && !ignored
}

// pendingMonths は、名指しの一覧の期限の上限（今日から。ADR-0702 決定18）。
const pendingMonths = 3

// pendingUsecase は、名指しの一覧の1件。Expires は UTC の日付（YYYY-MM-DD）で、その日まで受ける。
type pendingUsecase struct {
	Usecase string `json:"usecase"`
	Expires string `json:"expires"`
}

// readPending は、IAM の文を組む表に在って、期待残存の宣言がまだ無い usecase の名指しの一覧（pendingFile）を読みます。
// 一覧は等式の検査を迂回する宣言なので、名前ごとに期限を持つ（ADR-0702 決定18）。権限を足す変更が1件を足し、その usecase の
// 宣言を足す変更が消す。file が無いか、`{"usecase","expires"}` の配列でないか、知らない欄・欠けた欄・重なった欄・日付でない
// 期限・2つ目の値・同じ名前の重なりが在れば replica.ErrPrecondition にする。
func (j *job) readPending() ([]pendingUsecase, error) {
	raw, err := j.d.readFile(filepath.Join(j.o.repo, pendingFile))
	if err != nil {
		return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" を読めません")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))

	var entries []json.RawMessage
	if err := dec.Decode(&entries); err != nil || entries == nil {
		return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" が、usecase と expires の組の配列でない")
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" に、値が2つ以上在る")
	}

	pending := make([]pendingUsecase, 0, len(entries))
	seen := map[string]bool{}

	for _, entry := range entries {
		e, ok := decodePending(entry)
		if !ok {
			return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" が、usecase と expires の組の配列でない")
		}

		if e.Usecase == "" || seen[e.Usecase] {
			return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" に、usecase の欠けか重なりが在る")
		}

		if _, err := time.Parse(time.DateOnly, e.Expires); err != nil {
			return nil, xerrors.Wrap(replica.ErrPrecondition, pendingFile+" の expires が YYYY-MM-DD でない")
		}

		seen[e.Usecase] = true
		pending = append(pending, e)
	}

	return pending, nil
}

// decodePending は、一覧の1件を読みます。object で、キーの名前が usecase と expires の1つずつ（大文字小文字を区別する）で、
// 値がどちらも文字列のときだけ true を返す。encoding/json の構造体への読み取りは、キーの大文字小文字を区別せず、重なった
// キーは後の値を黙って採るので、token を順に読む（期限の過ぎた expires の後ろに、先の expires を書いた1件を受けない）。
// キーは JSON の文字列として比べるので、エスケープで書いた同じ名前も、同じキーに数える。
func decodePending(raw json.RawMessage) (pendingUsecase, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))

	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return pendingUsecase{}, false
	}

	fields := map[string]string{}

	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return pendingUsecase{}, false
		}

		name, _ := key.(string)
		if _, seen := fields[name]; seen || (name != "usecase" && name != "expires") {
			return pendingUsecase{}, false
		}

		value, err := dec.Token()
		if err != nil {
			return pendingUsecase{}, false
		}

		text, ok := value.(string)
		if !ok {
			return pendingUsecase{}, false
		}

		fields[name] = text
	}

	if len(fields) != 2 {
		return pendingUsecase{}, false
	}

	return pendingUsecase{Usecase: fields["usecase"], Expires: fields["expires"]}, true
}

// checkPolicyPrefixes は、宣言の usecase ごとの接頭辞が、Policy Test の宣言（IAM の文を組む表の写し）と同じことを
// 確かめます。表に在って宣言の無い usecase は、名指しの一覧（readPending）に在るものだけを受け、一覧の名前が、宣言を持つか、
// 表に無いか、期限を過ぎたか、期限が今日から pendingMonths か月より先なら NG にする。NG の名前は表から引かない。Policy Test の
// 宣言を読めないか、表が無ければ replica.ErrPrecondition にする。
func (j *job) checkPolicyPrefixes(prefixes map[string]string) error {
	pending, err := j.readPending()
	if err != nil {
		return err
	}

	raw, err := j.d.readFile(filepath.Join(j.o.repo, policyDeclFile))
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, policyDeclFile+" を読めません")
	}

	var body struct {
		PolicyPlan struct {
			DeploymentIdentity struct {
				ReplicaUsecases map[string]struct {
					Prefix string `json:"prefix"`
				} `json:"replica_usecases"`
			} `json:"deployment_identity"`
		} `json:"policy_plan"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.PolicyPlan.DeploymentIdentity.ReplicaUsecases) == 0 {
		return xerrors.Wrap(replica.ErrPrecondition, policyDeclFile+" の deployment_identity.replica_usecases を読めません")
	}

	policy := map[string]string{}
	for usecase, v := range body.PolicyPlan.DeploymentIdentity.ReplicaUsecases {
		policy[usecase] = v.Prefix
	}

	today := j.d.now().UTC().Format(time.DateOnly)
	limit := j.d.now().UTC().AddDate(0, pendingMonths, 0).Format(time.DateOnly)

	for _, p := range pending {
		_, declared := prefixes[p.Usecase]
		_, listed := policy[p.Usecase]

		switch {
		case declared:
			j.r.Fail(pendingFile + " に、宣言の在る usecase が在る: " + p.Usecase)
		case !listed:
			j.r.Fail(pendingFile + " に、" + policyDeclFile + " の deployment_identity.replica_usecases に無い usecase が在る: " + p.Usecase)
		case p.Expires < today:
			j.r.Fail(pendingFile + " の期限が過ぎた: " + p.Usecase)
		case p.Expires > limit:
			j.r.Fail(pendingFile + " の期限が、今日から3か月より先: " + p.Usecase)
		default:
			delete(policy, p.Usecase)
		}
	}

	if !maps.Equal(policy, prefixes) {
		j.r.Fail("宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う")
	}

	return nil
}

// checkEntries は、ci.mk の検証の入口の usecase の集合が宣言の usecase の集合と同じことと、掃除の入口の usecase の集合が、消す
// 種類（delete が none でない種類）を宣言する usecase の集合と同じことを確かめます。
func (j *job) checkEntries(decls []declaration) error {
	entries, err := j.d.ciEntries(j.o.repo)
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "ci.mk の入口を読めません")
	}

	var all, cleaned []string

	for _, d := range decls {
		all = append(all, d.Usecase)

		if d.Deletes() {
			cleaned = append(cleaned, d.Usecase)
		}
	}

	for _, c := range []struct {
		kind, text string
		want       []string
	}{
		{cientry.Test, "宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う", all},
		{cientry.Cleanup, "消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）", cleaned},
	} {
		var got []string

		for _, e := range entries {
			if e.Kind.Name == c.kind {
				got = append(got, e.Usecase)
			}
		}

		slices.Sort(got)

		if !slices.Equal(got, slices.Sorted(slices.Values(c.want))) {
			j.r.Fail(c.text)
		}
	}

	return nil
}
