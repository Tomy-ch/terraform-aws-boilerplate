package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const repo = "/repo"

// otherDeclJSON は、接頭辞 itzz の、Bucket 1つだけを作る usecase の宣言。
const otherDeclJSON = `{"usecase":"other","name_prefix":"itzz","project_max_length":16,"fixture_vars":[],
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-other","output":"bucket_name"}],"delete":"none"}},
"residue":[],"probes":["check"],"destroy":["clean"]}`

func fixturePath(usecase string) string {
	return filepath.Join(repo, "usecases", usecase, "tests", "integration", "replica", "outputs.tf")
}

func variablesPath(usecase string) string {
	return filepath.Join(filepath.Dir(fixturePath(usecase)), "variables.tf")
}

// variablesTF は、names の variable を宣言する fixture の .tf。
func variablesTF(names ...string) []byte {
	var b strings.Builder

	for _, n := range names {
		b.WriteString("variable \"" + n + "\" {\n  type = string\n}\n\n")
	}

	return []byte(b.String())
}

// outputsTF は、names の output を宣言する fixture の .tf。
func outputsTF(names ...string) []byte {
	var b strings.Builder

	for _, n := range names {
		b.WriteString("output \"" + n + "\" {\n  value = 1\n}\n\n")
	}

	return []byte(b.String())
}

func stateBackendOutputs() []byte {
	return outputsTF(
		"region", "state_bucket_name", "plan_output_bucket_name", "apply_output_bucket_name", "state_key_arn", "state_key_id",
		"state_key_alias_name", "output_key_arn", "output_key_id", "output_key_alias_name", "empty_role_names",
	)
}

func entries(usecases ...string) []cientry.Entry {
	var out []cientry.Entry

	for _, kind := range []string{cientry.Test, cientry.Cleanup} {
		for _, u := range usecases {
			out = append(out, cientry.Entry{Kind: cientry.Kind{Name: kind}, Env: "sandbox", Usecase: u})
		}
	}

	return append(out, cientry.Entry{Kind: cientry.Kind{Name: cientry.Plan}, Env: "sandbox"})
}

// declarationsRepo は、state-backend の宣言・fixture・Policy Test の宣言・ci.mk の入口が揃ったリポジトリ。
func declarationsRepo(t *testing.T) *harness {
	t.Helper()

	h := newHarness(t, nil)
	h.fs.Files[filepath.Join(repo, declarationsDir, "state-backend.json")] = []byte(declJSON)
	h.fs.Files[fixturePath("state-backend")] = stateBackendOutputs()
	h.fs.Files[variablesPath("state-backend")] = variablesTF("project", "integration_role_arn", "permissions_boundary_arn")
	h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"}}}}}`)
	h.fs.Files[filepath.Join(repo, pendingFile)] = []byte("[]\n")
	h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend"), nil }
	h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny"))
	h.fs.Files[probeMain("state-backend")] = []byte("package main\n")

	return h
}

const testRecipe = "define CI_TEST\n" + recipeBody + "\nendef\n"

func postProbeLines(usecase string, steps ...string) string {
	return strings.Replace(probeLines(usecase, steps...), "define CI_TEST_PROBES_", "define CI_TEST_POST_PROBES_", 1)
}

func probeMain(usecase string) string {
	return filepath.Join(repo, "scripts", "replica-probe-"+usecase, "main.go")
}

// probeLines は、usecase の検証の中身の段 steps を呼ぶ、ci.mk の define。
func probeLines(usecase string, steps ...string) string {
	var b strings.Builder

	b.WriteString("# 前\ndefine CI_TEST_PROBES_" + usecase + "\n")

	for i, s := range steps {
		if i > 0 {
			b.WriteString("\t")
		}

		b.WriteString("$$pb " + s + " $$common || true;")

		if i < len(steps)-1 {
			b.WriteString(" \\")
		}

		b.WriteString("\n")
	}

	b.WriteString("endef\n")

	return b.String()
}

// withOther は、2つ目の usecase（other）の宣言・fixture・Policy Test の宣言・入口を足す。
func withOther(h *harness) {
	h.fs.Files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(otherDeclJSON)
	h.fs.Files[fixturePath("other")] = outputsTF("region", "bucket_name")
	h.fs.Files[variablesPath("other")] = variablesTF("project")
	h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
	h.d.ciEntries = func(string) ([]cientry.Entry, error) {
		return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Test}, Env: "sandbox", Usecase: "other"}), nil
	}
	h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny") + probeLines("other", "check"))
	h.fs.Files[probeMain("other")] = []byte("package main\n")
}

const pinned = "❌ state-backend の宣言が、driver の持つ値（project の上限 16、fixture の入力 2、Bucket 3・鍵 2・alias 2・role 4 とその消し方、鍵の期待残存、検証の3段、destroy の3段）と違う\n"

// emptyDir は、dir を、在るが file を持たない directory として読ませる。
func emptyDir(h *harness, dir string) {
	readDir := h.d.readDir
	h.d.readDir = func(path string) ([]os.DirEntry, error) {
		if path == dir {
			return nil, nil
		}

		return readDir(path)
	}
}

// subdirEntry は、名前だけを持つ directory の os.DirEntry。
type subdirEntry struct{ replicatest.FileEntry }

func (subdirEntry) IsDir() bool { return true }

func runDeclarations(h *harness) (int, string) {
	var out bytes.Buffer

	code := execute([]string{"declarations", "-repo", repo}, &out, h.d)

	return code, out.String()
}

// withNetwork は、ID で見分ける種類を宣言する usecase（private-aws-access）の宣言・fixture・Policy Test の宣言・入口を足す。
func withNetwork(h *harness) {
	h.fs.Files[filepath.Join(repo, declarationsDir, "private-aws-access.json")] = []byte(networkJSON)
	h.fs.Files[fixturePath("private-aws-access")] = outputsTF(
		"region", "vpc_id", "subnet_a_id", "subnet_c_id", "route_table_id", "app_security_group_id", "endpoint_security_group_id", "notify_topic_name",
	)
	h.fs.Files[variablesPath("private-aws-access")] = variablesTF("project")
	h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(
		`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"private-aws-access":{"prefix":"itpa"}}}}}`)
	h.d.ciEntries = func(string) ([]cientry.Entry, error) {
		return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Test}, Env: "sandbox", Usecase: "private-aws-access"}), nil
	}
	h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny") + probeLines("private-aws-access", "endpoints"))
	h.fs.Files[probeMain("private-aws-access")] = []byte("package main\n")
}

func Test_job_declarations_idKinds(t *testing.T) {
	t.Parallel()

	t.Run("ID で見分ける種類の宣言と fixture が揃えば 0", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withNetwork(h)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "✅ 期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: private-aws-access state-backend\n", out)
	})

	for _, missing := range []string{"vpc_id", "subnet_c_id", "endpoint_security_group_id"} {
		t.Run("id_outputs の output（"+missing+"）を fixture が宣言していなければ 1", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			withNetwork(h)

			path := fixturePath("private-aws-access")
			require.Contains(t, string(h.fs.Files[path]), `output "`+missing+`" {`)
			h.fs.Files[path] = bytes.Replace(h.fs.Files[path], []byte(`output "`+missing+`" {`), []byte(`output "x" {`), 1)

			code, out := runDeclarations(h)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, out, "❌ 宣言が名指す output を、検証の fixture が宣言していない: private-aws-access\n")
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("fixture に余分な .tf.json が在れば 1", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withNetwork(h)
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("private-aws-access")), "extra.tf.json")] = []byte(`{}`)

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "❌ usecase の検証の fixture が .tf.json を持つ（variable と output を数えられない）: private-aws-access\n")
		assert.NotContains(t, out, "✅")
	})
}

func Test_job_declarations(t *testing.T) {
	t.Parallel()

	t.Run("揃ったリポジトリは 0 で、aws も terraform も起動せず、結果も書かない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		before := len(h.fs.Files)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "✅ 期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: state-backend\n", out)
		assert.Empty(t, h.aws.Calls)
		assert.Len(t, h.fs.Files, before)
	})

	t.Run("表にだけ在る usecase が名指しの一覧に在れば 0 で、宣言の在る usecase だけを並べる", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
		// 置き場は、scripts/README.md と CI の対象の宣言（.github/settings/checks.json）が字面で名指す。
		delete(h.fs.Files, filepath.Join(repo, pendingFile))
		h.fs.Files[filepath.Join(repo, "scripts/replica-test/pending-usecases.json")] = []byte(`[{"usecase":"other","expires":"2026-12-05"}]`)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "✅ 期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: state-backend\n", out)
	})

	t.Run("宣言を足した usecase が名指しの一覧に残っていれば 1", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withOther(h)
		h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(`[{"usecase":"other","expires":"2026-12-05"}]`)

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "❌ "+pendingFile+" に、宣言の在る usecase が在る: other\n"+replica.ErrNG.Error()+"\n", out)
	})

	t.Run("名指しの一覧の期限が過ぎていれば 1", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
		h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(`[{"usecase":"other","expires":"2026-12-04"}]`)

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "❌ "+pendingFile+" の期限が過ぎた: other\n❌ 宣言の usecase と接頭辞が、"+policyDeclFile+" の deployment_identity.replica_usecases と違う\n"+replica.ErrNG.Error()+"\n", out)
	})

	t.Run("2つの usecase が揃っていれば 0", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withOther(h)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, ": other state-backend\n")
	})

	declPath := func(name string) string { return filepath.Join(repo, declarationsDir, name) }

	for name, c := range map[string]struct {
		edit func(h *harness)
		want string
	}{
		"宣言の置き場が無い":        {func(h *harness) { delete(h.fs.Files, declPath("state-backend.json")) }, "期待残存の宣言の置き場を読めません"},
		"置き場を読めない":         {func(h *harness) { h.fs.FailRead[filepath.Join(repo, declarationsDir)] = true }, "期待残存の宣言の置き場を読めません"},
		"置き場が空の directory": {func(h *harness) { emptyDir(h, filepath.Join(repo, declarationsDir)) }, "期待残存の宣言が1件もありません"},
		"置き場に directory が在る": {func(h *harness) {
			readDir := h.d.readDir
			h.d.readDir = func(path string) ([]os.DirEntry, error) {
				entries, err := readDir(path)
				if path == filepath.Join(repo, declarationsDir) {
					entries = append(entries, subdirEntry{"sub.json"})
				}

				return entries, err
			}
		}, ".json の宣言でないものが在ります"},
		".json でない file が在る": {func(h *harness) { h.fs.Files[declPath("state-backend.json.bak")] = []byte(declJSON) }, ".json の宣言でないものが在ります"},
		"JSON でない宣言が在る":      {func(h *harness) { h.fs.Files[declPath("other.json")] = []byte(`{`) }, errDeclaration.Error()},
		"読めない宣言が在る": {func(h *harness) {
			h.fs.Files[declPath("other.json")] = nil
			h.fs.FailRead[declPath("other.json")] = true
		}, errDeclaration.Error()},
		"古い形の宣言が在る": {func(h *harness) {
			h.fs.Files[declPath("other.json")] = []byte(`{"usecase":"other","name_prefix":"itzz","present":{"s3-bucket":1}}`)
		}, errDeclaration.Error()},
		"Policy Test の宣言が無い":     {func(h *harness) { delete(h.fs.Files, filepath.Join(repo, policyDeclFile)) }, policyDeclFile + " を読めません"},
		"Policy Test の宣言に表が無い":   {func(h *harness) { h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{}}`) }, "replica_usecases を読めません"},
		"宣言のまだ無い usecase の一覧が無い": {func(h *harness) { delete(h.fs.Files, filepath.Join(repo, pendingFile)) }, pendingFile + " を読めません"},
		"ci.mk を読めない": {func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, errors.New("x") }
		}, "ci.mk の入口を読めません"},
	} {
		t.Run(name+"なら、判定できない（2）", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			c.edit(h)

			code, out := runDeclarations(h)
			assert.Equal(t, 2, code, out)
			assert.Contains(t, out, c.want)
			assert.NotContains(t, out, "✅")
		})
	}

	swap := func(old, replacement string) func(h *harness) {
		return func(h *harness) {
			if strings.Count(declJSON, old) != 1 {
				panic("置き換えが当たっていない: " + old)
			}

			h.fs.Files[declPath("state-backend.json")] = []byte(strings.Replace(declJSON, old, replacement, 1))
		}
	}

	for name, c := range map[string]struct{ mk, want string }{
		"後の段を持たない usecase に後の段の define だけを足す": {
			testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny") + postProbeLines("state-backend", "after"),
			"❌ ci.mk の CI_TEST_POST_PROBES_<usecase> が呼ぶ段が、宣言の post_probes と違う（持たない usecase は define を置かない）: state-backend\n",
		},
		"宣言の無い usecase の後の段の define だけを足す": {
			testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny") + postProbeLines("image-registry", "after"),
			"❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: image-registry\n",
		},
		"CI_TEST の定義の後で undefine する": {
			testRecipe + probeLines("state-backend", "backend-write", "e2e", "deny") + "undefine CI_TEST\n",
			"❌ ci.mk の 29 行目: define CI_TEST の本文の外に、$(call CI_TEST, の字面のほかの CI_TEST の名前が在る（コメントにも書かない）\n",
		},
		"CI_TEST から後の段の呼び出しだけを消す": {
			strings.Replace(testRecipe, "\t$(call CI_TEST_POST_PROBES_$(2),$(1),$(2)) \\\n", "", 1) + probeLines("state-backend", "backend-write", "e2e", "deny"),
			"❌ ci.mk の define CI_TEST が1つでないか、その本文が決まった字面（scripts/replica-test の recipeBody）と違う\n",
		},
	} {
		t.Run(name+"と、その行を出して 1", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(c.mk)

			code, out := runDeclarations(h)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 2, strings.Count(out, "❌"), "見たい1行と、まとめの1行だけ: "+out)
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("ci.mk の段の順だけが宣言と違えば、その行を出して 1", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(testRecipe + probeLines("state-backend", "e2e", "backend-write", "deny"))

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "❌ ci.mk の CI_TEST_PROBES_<usecase> が呼ぶ段が、宣言の probes と違う: state-backend\n")
		assert.NotContains(t, out, pinned)
		assert.NotContains(t, out, "✅")
	})

	for name, edit := range map[string]func(h *harness){
		"destroy を clean だけにした": swap(`"destroy":["not-empty","empty-versions","clean"]`, `"destroy":["clean"]`),
		"検証の段から deny を外した":      swap(`"probes":["backend-write","e2e","deny"]`, `"probes":["backend-write","e2e"]`),
		"検証の段の順を変えた":            swap(`"probes":["backend-write","e2e","deny"]`, `"probes":["e2e","backend-write","deny"]`),
		"Bucket の消し方を none にした": swap(`"output":"apply_output_bucket_name"}],"delete":"nuke"}`, `"output":"apply_output_bucket_name"}],"delete":"none"}`),
		"鍵の消し方を none にした":       swap(`"id_output":"output_key_id"}],"delete":"schedule"}`, `"id_output":"output_key_id"}],"delete":"none"}`),
		"project の上限を 17 にした":   swap(`"project_max_length":16`, `"project_max_length":17`),
		"期待残存の窓を 72 時間にした":      swap(`"tolerance_hours":24`, `"tolerance_hours":72`),
		"期待残存の日数を 7 にした":        swap(`"deletion_after_days":30`, `"deletion_after_days":7`),
		"role を5つにした":           swap(`{"name":"sandbox-ci-unlock"}]`, `{"name":"sandbox-ci-unlock"},{"name":"sandbox-ci-apply"}]`),
		"fixture の入力を空にした":      swap(`"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, `"fixture_vars":[]`),
		"fixture の入力を1つにした":     swap(`"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, `"fixture_vars":["integration_role_arn"]`),
	} {
		t.Run("state-backend の宣言の"+name+"なら、その行を出して 1", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			edit(h)

			code, out := runDeclarations(h)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, out, pinned)
			assert.NotContains(t, out, "✅")
		})
	}

	for name, c := range map[string]struct {
		edit func(h *harness)
		want string
	}{
		"fixture が、宣言の名指す output を1つ宣言していない": {func(h *harness) {
			h.fs.Files[fixturePath("state-backend")] = bytes.Replace(stateBackendOutputs(), []byte(`output "state_key_id" {`), []byte(`output "state_key" {`), 1)
		}, "❌ 宣言が名指す output を、検証の fixture が宣言していない: state-backend\n"},
		"fixture が region の output を宣言していない": {func(h *harness) {
			h.fs.Files[fixturePath("state-backend")] = bytes.Replace(stateBackendOutputs(), []byte(`output "region" {`), []byte(`output "aws_region" {`), 1)
		}, "❌ 宣言が名指す output を、検証の fixture が宣言していない: state-backend\n"},
		"fixture が、宣言の fixture_vars に無い variable を宣言している": {func(h *harness) {
			h.fs.Files[variablesPath("state-backend")] = variablesTF("project", "integration_role_arn", "permissions_boundary_arn", "env")
		}, "❌ 検証の fixture が、project と宣言の fixture_vars のほかの variable を宣言している: state-backend\n"},
		"fixture が、宣言の fixture_vars の variable を1つ宣言していない": {func(h *harness) {
			h.fs.Files[variablesPath("state-backend")] = variablesTF("project", "integration_role_arn")
		}, "❌ project か、宣言の fixture_vars の variable を、検証の fixture が宣言していない: state-backend\n"},
		"fixture の .tf を読めない": {func(h *harness) { h.fs.FailRead[fixturePath("state-backend")] = true },
			"❌ usecase の検証の fixture の .tf を読めない: state-backend\n"},
		"掃除の入口だけが余る": {func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) {
				return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Cleanup}, Usecase: "other"}), nil
			}
		}, "❌ 消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）\n"},
		"file の名前が usecase と違う": {func(h *harness) {
			h.fs.Files[filepath.Join(repo, declarationsDir, "state.json")] = h.fs.Files[filepath.Join(repo, declarationsDir, "state-backend.json")]
			delete(h.fs.Files, filepath.Join(repo, declarationsDir, "state-backend.json"))
		}, "❌ 宣言の file の名前が <usecase>.json でない: state-backend\n"},
		"接頭辞が前方一致": {func(h *harness) {
			withOther(h)
			h.fs.Files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"itzz"`, `"itsbx"`, 1))
		}, "❌ 宣言の接頭辞が、同じか、片方が他方の前方一致: other と state-backend\n"},
		"接頭辞が同じ": {func(h *harness) {
			withOther(h)
			h.fs.Files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"itzz"`, `"itsb"`, 1))
		}, "❌ 宣言の接頭辞が、同じか、片方が他方の前方一致: other と state-backend\n"},
		"Policy Test の宣言に無い usecase": {func(h *harness) {
			withOther(h)
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"Policy Test の宣言と接頭辞が違う": {func(h *harness) {
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itzz"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"Policy Test の宣言にだけ在る usecase": {func(h *harness) {
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"検証の入口の無い usecase": {func(h *harness) {
			withOther(h)
			h.d.ciEntries = func(string) ([]cientry.Entry, error) {
				return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Cleanup}, Usecase: "other"}), nil
			}
		}, "❌ 宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う\n"},
		"消し方が全部 none の usecase が掃除の入口を持つ": {func(h *harness) {
			withOther(h)
			h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend", "other"), nil }
		}, "❌ 消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）\n"},
		"消す種類を宣言する usecase が掃除の入口を持たない": {func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) {
				return []cientry.Entry{{Kind: cientry.Kind{Name: cientry.Test}, Env: "sandbox", Usecase: "state-backend"}}, nil
			}
		}, "❌ 消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）\n"},
		"宣言の無い usecase の入口": {func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend", "other"), nil }
		}, "❌ 宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う\n"},
		"fixture の無い usecase": {func(h *harness) {
			delete(h.fs.Files, fixturePath("state-backend"))
			delete(h.fs.Files, variablesPath("state-backend"))
		},
			"❌ usecase の検証の fixture（usecases/<usecase>/tests/integration/replica）が無い: state-backend\n"},
		"state-backend のほかの usecase が、版を消す3段を宣言": {func(h *harness) {
			withOther(h)
			h.fs.Files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"destroy":["clean"]`, `"destroy":["not-empty","empty-versions","clean"]`, 1))
		}, "❌ 版を消す destroy の3段を宣言できるのは state-backend だけ: other\n"},
		"state-backend の宣言から role が落ちた": {func(h *harness) {
			i, j := strings.Index(declJSON, `"iam-role":`), strings.Index(declJSON, `"residue":`)
			d := strings.TrimSuffix(strings.TrimSpace(declJSON[:i]), ",") + "},\n" + declJSON[j:]
			h.fs.Files[declPath("state-backend.json")] = []byte(d)
		}, pinned},
		"state-backend の宣言の Bucket が2つ": {func(h *harness) {
			d := strings.Replace(declJSON, `,`+"\n"+`{"name":"sandbox-tfapply","output":"apply_output_bucket_name"}`, ``, 1)
			h.fs.Files[filepath.Join(repo, declarationsDir, "state-backend.json")] = []byte(d)
		}, pinned},
	} {
		t.Run(name+"なら、その行を出して 1", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			c.edit(h)

			code, out := runDeclarations(h)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, out, c.want)
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("掃除の入口だけが余れば、検証の入口の行は出さない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) {
			return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Cleanup}, Usecase: "other"}), nil
		}

		code, out := runDeclarations(h)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "❌ 消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）\n"+replica.ErrNG.Error()+"\n", out)
	})
}

func Test_job_checkFixture(t *testing.T) {
	t.Parallel()

	check := func(h *harness, d declaration) string {
		var out bytes.Buffer

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkFixture(d)

		return out.String()
	}

	t.Run("宣言が名指す output を、fixture の .tf がすべて宣言していれば何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(declarationsRepo(t), testDecl(t)))
	})

	t.Run("output は、複数の .tf に分かれていてもよい", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = bytes.Replace(stateBackendOutputs(), []byte(`output "region" {`), []byte(`output "x" {`), 1)
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), "main.tf")] = outputsTF("region")

		assert.Empty(t, check(h, testDecl(t)))
	})

	t.Run(".tf でない file の output は数えない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = outputsTF("region")
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), "outputs.tf.bak")] = stateBackendOutputs()

		assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
	})

	for name, file := range map[string]string{"outputs.tf.json": `{"output":{"x":{"value":1}}}`, "extra.tf.json": `{"variable":{"extra":{}}}`, "empty.tf.json": `{}`} {
		t.Run("fixture が "+name+" を持てば、.tf が宣言を満たしていても NG", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), name)] = []byte(file)

			var out bytes.Buffer

			j := &job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}
			j.checkFixture(testDecl(t))

			assert.Equal(t, "❌ usecase の検証の fixture が .tf.json を持つ（variable と output を数えられない）: state-backend\n", out.String())
			require.ErrorIs(t, j.r.Result(), replica.ErrNG)
		})
	}

	t.Run("名前が .tf.json で終わる directory と、.tf.json で終わらない file は NG にしない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		dir := filepath.Dir(fixturePath("state-backend"))
		h.fs.Files[filepath.Join(dir, "outputs.tf.json.bak")] = []byte(`{}`)
		h.fs.Files[filepath.Join(dir, "tf.json")] = []byte(`{}`)

		readDir := h.d.readDir
		h.d.readDir = func(path string) ([]os.DirEntry, error) {
			entries, err := readDir(path)

			return append(entries, subdirEntry{"modules.tf.json"}), err
		}

		assert.Empty(t, check(h, testDecl(t)))
	})

	t.Run("字下げした最上位の output は数える", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = bytes.Replace(stateBackendOutputs(), []byte(`output "region" {`), []byte(`  output "region" {`), 1)

		assert.Empty(t, check(h, testDecl(t)))
	})

	for name, block := range map[string]string{
		"output でない block の label": `variable "region" {`,
		"入れ子の output":              "locals {}\nmodule \"m\" {\n  output \"region\" {",
		"label が2つの output":        `output "region" "x" {`,
		"label の無い output の中の属性":   "output {\n  region = 1",
	} {
		t.Run(name+"は数えない", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			raw := bytes.Replace(stateBackendOutputs(), []byte(`output "region" {`), []byte(block), 1)

			if strings.Contains(block, "module") {
				raw = bytes.Replace(raw, []byte("value = 1\n}\n\noutput \"state_bucket_name\""), []byte("value = 1\n}\n}\n\noutput \"state_bucket_name\""), 1)
			}

			h.fs.Files[fixturePath("state-backend")] = raw

			assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
		})
	}

	t.Run("行コメントの中の output は数えない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = bytes.Replace(stateBackendOutputs(), []byte(`output "region" {`), []byte(`# output "region" {`+"\n"+`output "x" {`), 1)

		assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
	})

	t.Run("block コメントの中の output は数えない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = append(outputsTF("x"), []byte("/*\n"+string(stateBackendOutputs())+"*/\n")...)

		assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
	})

	t.Run("heredoc の中の output は数えない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[fixturePath("state-backend")] = []byte("locals {\n  x = <<EOT\n" + string(stateBackendOutputs()) + "EOT\n}\n")

		assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
	})

	for name, file := range map[string]string{"名前が . で始まる": ".saved.tf", "名前が # で囲まれた": "#outputs.tf#"} {
		t.Run(name+" file は Terraform が読まないので、その output は数えない", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[fixturePath("state-backend")] = outputsTF("x")
			h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), file)] = stateBackendOutputs()

			assert.Contains(t, check(h, testDecl(t)), "❌ 宣言が名指す output を、検証の fixture が宣言していない")
		})
	}

	const (
		surplus = "❌ 検証の fixture が、project と宣言の fixture_vars のほかの variable を宣言している: state-backend\n"
		missing = "❌ project か、宣言の fixture_vars の variable を、検証の fixture が宣言していない: state-backend\n"
	)

	for name, c := range map[string]struct {
		variables []string
		want      string
	}{
		"1つ多い": {[]string{"project", "integration_role_arn", "permissions_boundary_arn", "env"}, surplus},
		"宣言の fixture_vars の1つが少ない": {[]string{"project", "permissions_boundary_arn"}, missing},
		"project が無い":              {[]string{"integration_role_arn", "permissions_boundary_arn"}, missing},
		"1つも無い":                    {nil, missing},
		"1つ少なく、別の1つが多い":            {[]string{"project", "integration_role_arn", "env"}, missing},
	} {
		t.Run("fixture の variable が"+name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[variablesPath("state-backend")] = variablesTF(c.variables...)

			assert.Equal(t, c.want, check(h, testDecl(t)))
		})
	}

	t.Run("fixture_vars が空の宣言は、project だけの fixture を受け、ほかの variable を持つ fixture を NG にする", func(t *testing.T) {
		t.Parallel()

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)

		h := declarationsRepo(t)
		withOther(h)
		assert.Empty(t, check(h, d))

		h.fs.Files[variablesPath("other")] = variablesTF("project", "integration_role_arn")
		assert.Equal(t, "❌ 検証の fixture が、project と宣言の fixture_vars のほかの variable を宣言している: other\n", check(h, d))
	})

	t.Run("variable は、複数の .tf に分かれていてもよい", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[variablesPath("state-backend")] = variablesTF("project")
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), "main.tf")] = variablesTF("integration_role_arn", "permissions_boundary_arn")

		assert.Empty(t, check(h, testDecl(t)))
	})

	for name, block := range map[string]string{
		"入れ子の variable":       "locals {}\nmodule \"m\" {\n  variable \"env\" {\n  }\n}\n",
		"label が2つの variable": "variable \"env\" \"x\" {\n}\n",
		"コメントの中の variable":    "# variable \"env\" {\n# }\n",
	} {
		t.Run(name+"は数えない", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[variablesPath("state-backend")] = append(variablesTF("project", "integration_role_arn", "permissions_boundary_arn"), []byte(block)...)

			assert.Empty(t, check(h, testDecl(t)))
		})
	}

	t.Run("Terraform が読まない file の variable は数えない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), "variables.tf.bak")] = variablesTF("env")

		assert.Empty(t, check(h, testDecl(t)))
	})

	t.Run("解釈できない .tf が在れば NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(filepath.Dir(fixturePath("state-backend")), "main.tf")] = []byte("output \"x\" {\n")

		assert.Equal(t, "❌ usecase の検証の fixture の .tf を解釈できない: state-backend\n", check(h, testDecl(t)))
	})

	t.Run("fixture の directory が無ければ NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		delete(h.fs.Files, fixturePath("state-backend"))
		delete(h.fs.Files, variablesPath("state-backend"))

		assert.Contains(t, check(h, testDecl(t)), "❌ usecase の検証の fixture（usecases/<usecase>/tests/integration/replica）が無い")
	})
}

func Test_job_checkDeclaration(t *testing.T) {
	t.Parallel()

	check := func(h *harness, d declaration) string {
		var out bytes.Buffer

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkDeclaration(d)

		return out.String()
	}

	t.Run("fixture が在り、種類と数が合う state-backend は何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(declarationsRepo(t), testDecl(t)))
	})

	t.Run("clean だけの destroy を宣言する usecase は、種類の下限を見ない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withOther(h)

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)
		assert.Empty(t, check(h, d))
	})

	t.Run("state-backend が鍵を1本しか宣言しなければ NG", func(t *testing.T) {
		t.Parallel()

		d := withCounts(t, testDecl(t), map[string]int{"s3-bucket": 3, "kms-key": 1, "kms-alias": 2, "iam-role": 4})
		assert.Equal(t, pinned, check(declarationsRepo(t), d))
	})

	t.Run("state-backend のほかの usecase は、driver の持つ値と照らさない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withOther(h)

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)

		d.ProjectMaxLength = 64

		assert.Empty(t, check(h, d))
	})
}

func Test_sameSet(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b []string
		want bool
	}{
		"同じ順":       {[]string{"a", "b"}, []string{"a", "b"}, true},
		"逆の順":       {[]string{"a", "b"}, []string{"b", "a"}, true},
		"両方が空":      {[]string{}, nil, true},
		"片方が1つ少ない":  {[]string{"a", "b"}, []string{"a"}, false},
		"同じ数で1つが違う": {[]string{"a", "b"}, []string{"a", "c"}, false},
		"片方が空":      {[]string{"a"}, []string{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, sameSet(c.a, c.b))
		})
	}

	t.Run("引数の順を変えない", func(t *testing.T) {
		t.Parallel()

		a := []string{"b", "a"}
		sameSet(a, []string{"a", "b"})

		assert.Equal(t, []string{"b", "a"}, a)
	})
}

func Test_job_checkPolicyPrefixes(t *testing.T) {
	t.Parallel()

	check := func(h *harness, prefixes map[string]string) (string, error) {
		var out bytes.Buffer

		err := (&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPolicyPrefixes(prefixes)

		return out.String(), err
	}

	t.Run("usecase ごとの接頭辞が同じなら何も出さない", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), map[string]string{"state-backend": "itsb"})
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("接頭辞が違えば NG の行", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), map[string]string{"state-backend": "itzz"})
		require.NoError(t, err)
		assert.Contains(t, out, "❌ 宣言の usecase と接頭辞が")
	})

	for name, raw := range map[string]string{
		"JSON でない": `{`, "表が空": `{"policy_plan":{"deployment_identity":{"replica_usecases":{}}}}`,
		"表が無い": `{"policy_plan":{"deployment_identity":{}}}`,
	} {
		t.Run("Policy Test の宣言が"+name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(raw)

			_, err := check(h, map[string]string{"state-backend": "itsb"})
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}
}

func Test_job_checkPolicyPrefixes_pending(t *testing.T) {
	t.Parallel()

	const (
		both     = `{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`
		three    = `{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"},"more":{"prefix":"itmm"}}}}}`
		mismatch = "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"
		other    = `[{"usecase":"other","expires":"2026-12-05"}]`
	)

	// 出力と、Report が NG を持つかを返す。
	check := func(t *testing.T, policy, pending string, prefixes map[string]string) (string, error) {
		t.Helper()

		h := declarationsRepo(t)
		if policy != "" {
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(policy)
		}

		h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(pending)

		var out bytes.Buffer

		r := replica.NewReport(&out)
		require.NoError(t, (&job{o: options{repo: repo}, d: h.d, r: r}).checkPolicyPrefixes(prefixes))

		return out.String(), r.Result()
	}

	own := map[string]string{"state-backend": "itsb"}

	for name, c := range map[string]struct {
		policy, pending string
	}{
		"表に在って宣言の無い usecase が、今日が期限の一覧に在る": {both, other},
		"期限が今日からちょうど3か月":                   {both, `[{"usecase":"other","expires":"2027-03-05"}]`},
		"表にだけ在る2つの usecase が、どちらも一覧に在る":    {three, `[{"usecase":"other","expires":"2026-12-05"},{"usecase":"more","expires":"2027-01-01"}]`},
	} {
		t.Run(name+"なら、何も出さない", func(t *testing.T) {
			t.Parallel()

			out, result := check(t, c.policy, c.pending, own)
			require.NoError(t, result)
			assert.Empty(t, out)
		})
	}

	// 現地では 5月6日でも、UTC では 5月5日。3か月は暦で数える（5月5日から 8月5日までは 92 日）。
	local := time.Date(2027, 5, 6, 0, 30, 0, 0, time.FixedZone("JST", 9*60*60))

	for expires, want := range map[string]string{
		"2027-05-05": "",
		"2027-05-04": "❌ " + pendingFile + " の期限が過ぎた: other\n" + mismatch,
		"2027-08-05": "",
		"2027-08-06": "❌ " + pendingFile + " の期限が、今日から3か月より先: other\n" + mismatch,
	} {
		t.Run("今日は UTC の日付で、上限は暦の3か月: 期限 "+expires, func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.d.now = func() time.Time { return local }
			h.fs.Files[filepath.Join(repo, policyDeclFile)] = []byte(both)
			h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(`[{"usecase":"other","expires":"` + expires + `"}]`)

			var out bytes.Buffer

			require.NoError(t, (&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPolicyPrefixes(own))
			assert.Equal(t, want, out.String())
		})
	}

	for name, c := range map[string]struct {
		policy, pending string
		prefixes        map[string]string
		want            string
	}{
		"一覧に無い usecase が表にだけ在る": {three, other, own, mismatch},
		"一覧の usecase が宣言を持つ": {
			both, other, map[string]string{"state-backend": "itsb", "other": "itzz"},
			"❌ " + pendingFile + " に、宣言の在る usecase が在る: other\n",
		},
		"一覧の usecase が表に無い": {
			"", other, own,
			"❌ " + pendingFile + " に、" + policyDeclFile + " の deployment_identity.replica_usecases に無い usecase が在る: other\n",
		},
		"一覧の usecase の期限が昨日": {
			both, `[{"usecase":"other","expires":"2026-12-04"}]`, own,
			"❌ " + pendingFile + " の期限が過ぎた: other\n" + mismatch,
		},
		"一覧の usecase の期限が、今日から3か月の次の日": {
			both, `[{"usecase":"other","expires":"2027-03-06"}]`, own,
			"❌ " + pendingFile + " の期限が、今日から3か月より先: other\n" + mismatch,
		},
		"一覧の2つ目の usecase だけが表に無い": {
			both, `[{"usecase":"other","expires":"2026-12-05"},{"usecase":"more","expires":"2026-12-05"}]`, own,
			"❌ " + pendingFile + " に、" + policyDeclFile + " の deployment_identity.replica_usecases に無い usecase が在る: more\n",
		},
		"一覧の1つ目の usecase だけが表に無い（2つ目は受ける）": {
			both, `[{"usecase":"more","expires":"2026-12-05"},{"usecase":"other","expires":"2026-12-05"}]`, own,
			"❌ " + pendingFile + " に、" + policyDeclFile + " の deployment_identity.replica_usecases に無い usecase が在る: more\n",
		},
		"一覧の1つ目が表に無く、2つ目の期限が過ぎている（どちらも名指し、等式も落ちる）": {
			both, `[{"usecase":"more","expires":"2026-12-05"},{"usecase":"other","expires":"2026-12-04"}]`, own,
			"❌ " + pendingFile + " に、" + policyDeclFile + " の deployment_identity.replica_usecases に無い usecase が在る: more\n" +
				"❌ " + pendingFile + " の期限が過ぎた: other\n" + mismatch,
		},
		"一覧に在っても、宣言の在る usecase の接頭辞が違う": {both, other, map[string]string{"state-backend": "itzz"}, mismatch},
	} {
		t.Run(name+"なら、その NG の行だけを出し、Report が NG を持つ", func(t *testing.T) {
			t.Parallel()

			out, result := check(t, c.policy, c.pending, c.prefixes)
			require.ErrorIs(t, result, replica.ErrNG)
			assert.Equal(t, c.want, out)
		})
	}

	t.Run("一覧を読めなければ、何も出さずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(`{}`)

		var out bytes.Buffer

		require.ErrorIs(t, (&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPolicyPrefixes(own), replica.ErrPrecondition)
		assert.Empty(t, out.String())
	})
}

func Test_job_readPending(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, edit func(h *harness)) ([]pendingUsecase, error) {
		t.Helper()

		h := declarationsRepo(t)
		edit(h)

		return (&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&bytes.Buffer{})}).readPending()
	}

	put := func(raw string) func(h *harness) {
		return func(h *harness) { h.fs.Files[filepath.Join(repo, pendingFile)] = []byte(raw) }
	}

	t.Run("空の配列は、空の一覧", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, put("[]\n"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("usecase と期限の組を、書いた順で返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, put("[\n  { \"usecase\": \"other\", \"expires\": \"2027-01-31\" },\n  { \"usecase\": \"more\", \"expires\": \"2026-12-05\" }\n]\n"))
		require.NoError(t, err)
		assert.Equal(t, []pendingUsecase{{Usecase: "other", Expires: "2027-01-31"}, {Usecase: "more", Expires: "2026-12-05"}}, got)
	})

	for name, edit := range map[string]func(h *harness){
		"file が無い":   func(h *harness) { delete(h.fs.Files, filepath.Join(repo, pendingFile)) },
		"file を読めない": func(h *harness) { h.fs.FailRead[filepath.Join(repo, pendingFile)] = true },
		"空の file":    put(""), "JSON でない": put(`[`), "null": put(`null`), "object": put(`{"usecase":"other","expires":"2026-12-05"}`),
		"名前だけの配列":        put(`["other"]`),
		"要素が null":       put(`[null]`),
		"usecase が無い":    put(`[{"expires":"2026-12-05"}]`),
		"usecase が空":     put(`[{"usecase":"","expires":"2026-12-05"}]`),
		"expires が無い":    put(`[{"usecase":"other"}]`),
		"expires が日付でない": put(`[{"usecase":"other","expires":"2026-13-01"}]`),
		"expires が時刻つき":  put(`[{"usecase":"other","expires":"2026-12-05T00:00:00Z"}]`),
		"知らない欄":          put(`[{"usecase":"other","expires":"2026-12-05","reason":"x"}]`),
		"配列の後に配列":        put(`[] []`),
		"配列の後に object":   put(`[] {}`),
		"配列の後の値が途中で終わる":  put(`[] [`),
		"数の要素":           put(`[1]`),
		"usecase が数":     put(`[{"usecase":1,"expires":"2026-12-05"}]`),
		"expires が数":     put(`[{"usecase":"other","expires":20261205}]`),
		"expires が null": put(`[{"usecase":"other","expires":null}]`),
		"expires が2つ":    put(`[{"usecase":"other","expires":"2026-12-04","expires":"2026-12-05"}]`),
		"usecase が2つ":    put(`[{"usecase":"more","usecase":"other","expires":"2026-12-05"}]`),
		"キーの大文字小文字が違う":   put(`[{"Usecase":"other","expires":"2026-12-05"}]`),
		"要素が配列":          put(`[["other","2026-12-05"]]`),
		"同じ usecase が2つ": put(`[{"usecase":"other","expires":"2026-12-05"},{"usecase":"more","expires":"2026-12-05"},{"usecase":"other","expires":"2026-12-06"}]`),
	} {
		t.Run(name+"なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			got, err := read(t, edit)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Nil(t, got)
		})
	}
}

func Test_decodePending(t *testing.T) {
	t.Parallel()

	t.Run("usecase と expires の文字列の組を返す（欄の順と、キーのエスケープの書き方は問わない）", func(t *testing.T) {
		t.Parallel()

		for _, raw := range []string{
			`{"usecase":"other","expires":"2026-12-05"}`, `{ "expires": "2026-12-05", "usecase": "other" }`,
			`{"\u0075secase":"other","expires":"2026-12-05"}`,
		} {
			got, ok := decodePending(json.RawMessage(raw))
			require.True(t, ok, raw)
			assert.Equal(t, pendingUsecase{Usecase: "other", Expires: "2026-12-05"}, got)
		}
	})

	for name, raw := range map[string]string{
		"null": `null`, "文字列": `"other"`, "配列": `["other","2026-12-05"]`, "空の object": `{}`,
		"キーと値を並べた配列":         `["usecase","other","expires","2026-12-05"]`,
		"エスケープで書いた同じキーとの重なり": `{"usecase":"other","\u0075secase":"more","expires":"2026-12-05"}`,
		"usecase だけ": `{"usecase":"other"}`, "expires だけ": `{"expires":"2026-12-05"}`,
		"知らない欄":         `{"usecase":"other","expires":"2026-12-05","reason":"x"}`,
		"値が数":           `{"usecase":"other","expires":1}`,
		"値が object":     `{"usecase":{"name":"other"},"expires":"2026-12-05"}`,
		"重なった欄（同じ値）":    `{"usecase":"other","usecase":"other","expires":"2026-12-05"}`,
		"重なった欄（後が先の期限）": `{"usecase":"other","expires":"2026-12-04","expires":"2026-12-05"}`,
		"字面の違うキー":       `{"usecase":"other","Expires":"2026-12-05"}`,
	} {
		t.Run(name+"は受けない", func(t *testing.T) {
			t.Parallel()

			got, ok := decodePending(json.RawMessage(raw))
			require.False(t, ok)
			assert.Equal(t, pendingUsecase{}, got)
		})
	}
}

func Test_job_checkEntries(t *testing.T) {
	t.Parallel()

	const (
		testDiffers    = "❌ 宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う\n"
		cleanupDiffers = "❌ 消す種類を宣言する usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う（消し方が全部 none の usecase は、掃除の入口を持たない）\n"
	)

	other := func(t *testing.T) declaration {
		t.Helper()

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "other.json")
		require.NoError(t, err)

		return d
	}

	testEntry := func(usecase string) cientry.Entry {
		return cientry.Entry{Kind: cientry.Kind{Name: cientry.Test}, Env: "sandbox", Usecase: usecase}
	}

	check := func(h *harness, decls ...declaration) (string, error) {
		var out bytes.Buffer

		err := (&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkEntries(decls)

		return out.String(), err
	}

	t.Run("検証と掃除の入口の usecase が宣言と同じなら何も出さない", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), testDecl(t))
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("消し方が全部 none の usecase は、検証の入口だけを持てば何も出さない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) {
			return append(entries("state-backend"), testEntry("other")), nil
		}

		out, err := check(h, other(t), testDecl(t))
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("消し方が全部 none の usecase が掃除の入口を持てば NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("other", "state-backend"), nil }

		out, err := check(h, other(t), testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, cleanupDiffers, out)
	})

	t.Run("消す種類を宣言する usecase が掃除の入口を持たなければ NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return []cientry.Entry{testEntry("state-backend")}, nil }

		out, err := check(h, testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, cleanupDiffers, out)
	})

	t.Run("検証の入口の無い usecase は NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), other(t), testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, testDiffers, out)
	})

	scheduled := func(t *testing.T) declaration {
		t.Helper()

		d, err := readDeclaration(func(string) ([]byte, error) {
			return []byte(`{"usecase":"keyed","name_prefix":"itky","project_max_length":16,"fixture_vars":[],
"kinds":{"kms-key":{"keys":[{"arn_output":"key_arn","id_output":"key_id"}],"delete":"schedule"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["check"],"destroy":["clean"]}`), nil
		}, "keyed.json")
		require.NoError(t, err)

		return d
	}

	t.Run("state-backend のほかの usecase も、消す種類を宣言すれば、掃除の入口が要る", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) {
			return append(entries("state-backend"), testEntry("keyed")), nil
		}

		out, err := check(h, scheduled(t), testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, cleanupDiffers, out)

		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("keyed", "state-backend"), nil }

		out, err = check(h, scheduled(t), testDecl(t))
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("入口が1件も無ければ、検証と掃除の両方で NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, nil }

		out, err := check(h, testDecl(t))
		require.NoError(t, err)
		assert.Equal(t, testDiffers+cleanupDiffers, out)
	})

	t.Run("ci.mk を読めなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, errors.New("x") }

		_, err := check(h, testDecl(t))
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}

func Test_loadedByTerraform(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"outputs.tf": true, "main.tf": true,
		"outputs.tf.bak": false, "outputs.tf.json": false, "README.md": false,
		".saved.tf": false, "outputs.tf~": false, "#outputs.tf#": false, "#outputs.tf": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, loadedByTerraform(name))
		})
	}
}

func Test_job_checkProbeLines(t *testing.T) {
	t.Parallel()

	const (
		differs    = "❌ ci.mk の CI_TEST_PROBES_<usecase> が呼ぶ段が、宣言の probes と違う: state-backend\n"
		unreadable = "❌ ci.mk の CI_TEST_PROBES_<usecase> の define を読めない（ちょうど1つで endef で閉じ、どの行も段を1つだけ呼ぶ形にする）: state-backend\n"
	)

	check := func(h *harness) string {
		var out bytes.Buffer

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkProbeLines(testDecl(t))

		return out.String()
	}

	t.Run("define の段が宣言の probes と同じ名前で同じ順で、binary の directory が在れば何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(declarationsRepo(t)))
	})

	const (
		good = "define CI_TEST_PROBES_state-backend\n$$pb backend-write $$common || true; \\\n\t$$pb e2e $$common || true; \\\n\t$$pb deny $$common || true;\nendef\n"
		two  = "define CI_TEST_PROBES_state-backend\n$$pb backend-write $$common || true; \\\n\t$$pb e2e $$common || true;\nendef\n"
	)

	t.Run("define が file の先頭に在っても読む", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(good)

		assert.Empty(t, check(h))
	})

	t.Run("コメントの行と、別の usecase の define が名前を持っていても読む", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte("# CI_TEST_PROBES_state-backend は段を呼ぶ\n" + good + probeLines("state-backend-2", "check"))

		assert.Empty(t, check(h))
	})

	t.Run("ほかの行の行末のコメントが名前を持っていても読む", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte("X = 1 # CI_TEST_PROBES_state-backend 用\n" + good)

		assert.Empty(t, check(h))
	})

	t.Run("偶数本の \\ の後ろの # はコメントの始まりなので、その後ろの名前は読まない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte("X = value\\\\# CI_TEST_PROBES_state-backend\n" + good)

		assert.Empty(t, check(h))
	})

	t.Run("段の引数の形（make の関数、make の変数、引用した変数、= で結んだ flag）を読む", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte("define CI_TEST_PROBES_state-backend\n" +
			"$$pb backend-write $$common -fixture $(abspath usecases/$(2)/tests/integration/backend-write) || true; \\\n" +
			"\t$$pb e2e $$common -region=\"$$region\" || true; \\\n" +
			"\t$$pb deny $$common -region \"$$region\" -resident $(TF_LOCAL_PROJECT) -run \"$$run\" || true;\nendef\n")

		assert.Empty(t, check(h))
	})

	for name, mk := range map[string]string{
		"段の行が無い":           probeLines("state-backend"),
		"段が1つ足りない":         probeLines("state-backend", "backend-write", "e2e"),
		"段が1つ多い":           probeLines("state-backend", "backend-write", "e2e", "deny", "check"),
		"段の順が違う":           probeLines("state-backend", "e2e", "backend-write", "deny"),
		"段の名前が違う":          probeLines("state-backend", "backend-write", "e2e", "denny"),
		"endef の後ろの段は数えない": two + "\t$$pb deny $$common || true;\n",
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(mk)

			assert.Equal(t, differs, check(h))
		})
	}

	for name, mk := range map[string]string{
		"define が無い":             "define CI_TEST\nendef\n",
		"別の usecase の define だけ": probeLines("other", "backend-write", "e2e", "deny"),
		"同じ名前の define が後ろにもう1つ在る（make は後の定義を使う）": good + two,
		"endef で閉じていない":                            strings.TrimSuffix(good, "endef\n"),
		"define の外で名前へ代入している":                      good + "CI_TEST_PROBES_state-backend = true;\n",
		"1行が段を2つ呼ぶ（結果は後の起動が上書きする）":                 strings.Replace(good, "\t$$pb e2e $$common || true; \\", "\t$$pb e2e $$common || true; $$pb e2e $$common || true; \\", 1),
		"段の失敗を || true で受けない行":                     strings.Replace(good, "\t$$pb e2e $$common || true; \\", "\t$$pb e2e $$common; \\", 1),
		"本文にコメントの行（外した段）が在る":                       strings.Replace(two, "endef\n", "# $$pb deny $$common || true;\nendef\n", 1),
		"本文に段の呼び出しでない行が在る":                         strings.Replace(good, "endef\n", "\techo done;\nendef\n", 1),
		"先頭の段の行が継続の \\ を持たない（後の段が別のレシピの行になる）":      strings.Replace(good, "$$pb backend-write $$common || true; \\", "$$pb backend-write $$common || true;", 1),
		"最後の段の行が継続の \\ を持つ":                        strings.Replace(good, "$$pb deny $$common || true;", "$$pb deny $$common || true; \\", 1),
		"段の引数が入力の付け替えを持つ（失敗すると段が起動しない）":            strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common < \"$$missing\"", 1),
		"引用を次の行で閉じる（後の段が引数に入り、起動しない）":              strings.Replace(strings.Replace(good, "$$pb backend-write $$common", "$$pb backend-write $$common -fixture \"path", 1), "$$pb e2e $$common", "$$pb e2e $$common\"", 1),
		"段の引数が make の error の関数を持つ（展開で make が止まる）": strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common -fixture $(error missing)", 1),
		"エスケープした # の後ろで、target ごとに名前へ代入している":       good + "alias\\#1 ci-test: CI_TEST_PROBES_state-backend = true;\n",
		"段が共通の引数（$$common）を持たない":                   strings.Replace(good, "$$pb e2e $$common", "$$pb e2e", 1),
		"引用した変数が、入口の用意しない名前（set -u でシェルが止まる）":      strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common -region \"$$zone\"", 1),
		"裸の変数が、入口の用意しない名前":                         strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common $$zone", 1),
		"入口の用意する名前の変数を、引用せずに使う":                    strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common -region $$region", 1),
		"段の引数がコマンドの置き換えを持つ":                        strings.Replace(good, "$$pb e2e $$common", "$$pb e2e $$common $$(true)", 1),
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(mk)

			assert.Equal(t, unreadable, check(h))
		})
	}

	t.Run("ci.mk を読めなければ NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.fs.FailRead[filepath.Join(repo, cientry.Makefile)] = true

		assert.Equal(t, "❌ ci.mk を読めない: state-backend\n", check(h))
	})

	t.Run("検証の中身の binary の directory が無ければ NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		delete(h.fs.Files, probeMain("state-backend"))

		assert.Equal(t, "❌ usecase の検証の中身の binary（scripts/replica-probe-<usecase>）が無い: state-backend\n", check(h))
	})
}

func Test_probeCalls(t *testing.T) {
	t.Parallel()

	t.Run("define の本文の段を、行の順に返す", func(t *testing.T) {
		t.Parallel()

		called, ok := probeCalls(probeLines("state-backend", "backend-write", "e2e", "deny"), "CI_TEST_PROBES_state-backend")
		assert.True(t, ok)
		assert.Equal(t, []string{"backend-write", "e2e", "deny"}, called)
	})

	t.Run("名前が usecase の名前で始まる別の define は数えない", func(t *testing.T) {
		t.Parallel()

		called, ok := probeCalls(probeLines("state-backend-2", "check")+probeLines("state-backend", "e2e"), "CI_TEST_PROBES_state-backend")
		assert.True(t, ok)
		assert.Equal(t, []string{"e2e"}, called)
	})

	t.Run("段を呼ばない define は、空の列で読める", func(t *testing.T) {
		t.Parallel()

		called, ok := probeCalls(probeLines("state-backend"), "CI_TEST_PROBES_state-backend")
		assert.True(t, ok)
		assert.Empty(t, called)
	})

	t.Run("define が2つ在れば読めない", func(t *testing.T) {
		t.Parallel()

		_, ok := probeCalls(probeLines("state-backend", "e2e")+probeLines("state-backend", "e2e"), "CI_TEST_PROBES_state-backend")
		assert.False(t, ok)
	})
}

func Test_job_checkPostProbeLines(t *testing.T) {
	t.Parallel()

	const (
		differs = "❌ ci.mk の CI_TEST_POST_PROBES_<usecase> が呼ぶ段が、宣言の post_probes と違う（持たない usecase は define を置かない）: state-backend\n"
		base    = "define CI_TEST_PROBES_state-backend\n$$pb e2e $$common || true;\nendef\n"
	)

	check := func(t *testing.T, mk string, post ...string) string {
		t.Helper()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(mk)

		d := testDecl(t)
		d.PostProbes = post

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPostProbeLines(d)

		return out.String()
	}

	t.Run("後の段を持たない usecase は、define が無ければ何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, base))
	})

	t.Run("define の段が宣言の post_probes と同じ名前で同じ順なら何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, base+postProbeLines("state-backend", "after", "later"), "after", "later"))
	})

	for name, c := range map[string]struct {
		mk   string
		post []string
	}{
		"後の段を持たない usecase に define が在る":        {base + postProbeLines("state-backend", "after"), nil},
		"後の段を持たない usecase に、段を呼ばない define が在る": {base + postProbeLines("state-backend"), nil},
		"後の段を宣言したのに define が無い":                {base, []string{"after"}},
		"段の順が違う":                  {base + postProbeLines("state-backend", "later", "after"), []string{"after", "later"}},
		"段が足りない":                  {base + postProbeLines("state-backend", "after"), []string{"after", "later"}},
		"define が2つ在る":            {base + postProbeLines("state-backend", "after") + postProbeLines("state-backend", "after"), []string{"after"}},
		"define の外で名前へ代入している":     {base + "CI_TEST_POST_PROBES_state-backend = true;\n", nil},
		"前の段の define に、後の段を並べている": {"define CI_TEST_PROBES_state-backend\n$$pb e2e $$common || true; \\\n\t$$pb after $$common || true;\nendef\n", []string{"after"}},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, differs, check(t, c.mk, c.post...))
		})
	}

	t.Run("ci.mk を読めなければ NG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.FailRead[filepath.Join(repo, cientry.Makefile)] = true

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPostProbeLines(testDecl(t))

		assert.Equal(t, "❌ ci.mk を読めない: state-backend\n", out.String())
	})
}

func Test_job_checkRecipe(t *testing.T) {
	t.Parallel()

	const disordered = "❌ ci.mk の define CI_TEST が1つでないか、その本文が決まった字面（scripts/replica-test の recipeBody）と違う\n"

	check := func(t *testing.T, mk string) string {
		t.Helper()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(mk)

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkRecipe()

		return out.String()
	}

	t.Run("決まった字面の本体は何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, testRecipe))
	})

	t.Run("順が違えば NG", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, disordered, check(t, "define CI_TEST\n$$rt residue $$common || true;\nendef\n"))
	})

	t.Run("本文の外の名前は、行の中身を出さずに、行ごとに NG", func(t *testing.T) {
		t.Parallel()

		const stray = "❌ ci.mk の %d 行目: define CI_TEST の本文の外に、$(call CI_TEST, の字面のほかの CI_TEST の名前が在る（コメントにも書かない）\n"

		assert.Equal(t, fmt.Sprintf(stray, 23)+fmt.Sprintf(stray, 25), check(t, testRecipe+"undefine CI_TEST\n\nCI_TEST := arn:aws:sqs:ap-northeast-1:111111111111:q\n"))
	})

	t.Run("本文が違い、外にも名前が在れば、両方 NG", func(t *testing.T) {
		t.Parallel()

		out := check(t, strings.Replace(testRecipe, "@set -eu;", "@set -e;", 1)+"undefine CI_TEST\n")
		assert.Equal(t, disordered+"❌ ci.mk の 23 行目: define CI_TEST の本文の外に、$(call CI_TEST, の字面のほかの CI_TEST の名前が在る（コメントにも書かない）\n", out)
	})

	t.Run("ci.mk を読めなければ NG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.FailRead[filepath.Join(repo, cientry.Makefile)] = true

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkRecipe()

		assert.Equal(t, "❌ ci.mk を読めない\n", out.String())
	})
}

func Test_recipeFixed(t *testing.T) {
	t.Parallel()

	const (
		probes  = "\t$(call CI_TEST_PROBES_$(2),$(1),$(2)) \\\n"
		post    = "\t$(call CI_TEST_POST_PROBES_$(2),$(1),$(2)) \\\n"
		present = "\t$$rt present $$common -region \"$$region\" || true; \\\n"
		clean   = "\t$$rt destroy $$common -region \"$$region\" $$fixture $$role -expect clean || true; \\\n"
		residue = "\t$$rt residue $$common -region \"$$region\" || true; \\\n"
		verdict = "\t./$(SCRIPT_BIN)/replica-test verdict -decl \"$(call CI_TEST_DECL,$(2))\" -work $(call CI_TEST_WORK,$(1),$(2))\n"
	)

	replaced := func(old, repl string) string {
		require.Equal(t, 1, strings.Count(testRecipe, old), old)

		return strings.Replace(testRecipe, old, repl, 1)
	}

	for name, mk := range map[string]string{
		"決まった字面だけ":        testRecipe,
		"入口が CI_TEST を呼ぶ": testRecipe + "ci-test-x:\n\t$(call CI_TEST,sandbox,x)\n",
		"CI_TEST で始まる、より長い名前の定義と代入が在る": testRecipe + "define CI_TEST_PROBES_x\nendef\nCI_TEST_WORK = $(abspath tmp)\nCI_TEST.x := 1\n",
		"本文の前に、ほかの行が在る":                "X := 1\n" + testRecipe,
	} {
		t.Run(name+"なら、字面は同じで、外の名前は無い", func(t *testing.T) {
			t.Parallel()

			fixed, stray := recipeFixed(mk)
			assert.True(t, fixed)
			assert.Empty(t, stray)
		})
	}

	for name, mk := range map[string]string{
		"後の段を destroy-clean の前に呼ぶ":      replaced(clean+post, post+clean),
		"後の段を residue の後に呼ぶ":            replaced(post+residue, residue+post),
		"後の段を呼ばない":                      replaced(post, ""),
		"前の段を呼ばない":                      replaced(probes, ""),
		"後の段を2回呼ぶ":                      replaced(post, post+post),
		"後の段の呼び出しの前に条件を置く":              replaced(post, "\ttest -n \"$$x\" && $(call CI_TEST_POST_PROBES_$(2),$(1),$(2)) \\\n"),
		"residue を呼ばない":                 replaced(residue, ""),
		"verdict を呼ばない":                 replaced(verdict, "\ttrue\n"),
		"verdict の失敗を || true で受ける":     replaced(verdict, strings.TrimSuffix(verdict, "\n")+" || true\n"),
		"verdict の後に、もう1行在る":            replaced(verdict, strings.TrimSuffix(verdict, "\n")+"; \\\n\ttrue\n"),
		"verdict の行が継続で終わる":             replaced(verdict, strings.TrimSuffix(verdict, "\n")+" \\\n"),
		"verdict の行末に空白が在る":             replaced(verdict, strings.TrimSuffix(verdict, "\n")+" \n"),
		"present の行の継続の \\ が欠けている":      replaced(present, strings.TrimSuffix(present, " \\\n")+"\n"),
		"residue の行末の \\ が2本在る":         replaced(residue, strings.TrimSuffix(residue, "\n")+"\\\n"),
		"段を $$pb で直に呼ぶ行が在る":             replaced(residue, "\t$$pb after $$common || true; \\\n"+residue),
		"行の途中で、段を $$pb で直に呼ぶ":           replaced(residue, strings.TrimSuffix(residue, " \\\n")+" $$pb after $$common || true; \\\n"),
		"正しい定義の後に、本文の無い定義がもう1つ在る":       testRecipe + "define CI_TEST\nendef\n",
		"正しい本文の define が endef で閉じていない": "define CI_TEST\n" + recipeBody,
		"定義の行の直前の行が継続で終わる":              "define OTHER # \\\n" + testRecipe,
		"define CI_TEST が無い":            "define CI_TEST_PROBES_x\nendef\n",
		"空の入力":                          "",
	} {
		t.Run(name+"なら、字面が違う", func(t *testing.T) {
			t.Parallel()

			fixed, stray := recipeFixed(mk)
			assert.False(t, fixed)
			assert.Empty(t, stray)
		})
	}

	// testRecipe は 22 行。続けた行は 23 行目から。
	for name, c := range map[string]struct {
		tail string
		want []int
	}{
		"正しい定義の後で undefine する":                        {"undefine CI_TEST\n", []int{23}},
		"undefine と名前を継続で2行に分ける":                      {"undefine \\\nCI_TEST\n", []int{24}},
		"改行の無いまま入力が終わる":                               {"undefine CI_TEST", []int{23}},
		"正しい定義の後で override define する":                 {"override define CI_TEST\n@true\nendef\n", []int{23}},
		"CI_TEST := で代入している":                          {"CI_TEST := true\n", []int{23}},
		"target ごとに CI_TEST へ代入している":                  {"ci-test-x: CI_TEST = true\n", []int{23}},
		"呼び出しと同じ行で CI_TEST へ代入している":                   {"CI_TEST := $(call CI_TEST,sandbox,x)\n", []int{23}},
		"CI_TEST を call を経ずに展開している":                   {"ci-test-x:\n\t$(CI_TEST)\n", []int{24}},
		"recipe の # の後ろで CI_TEST を展開している":             {"ci-test-x:\n\t@echo '# $(origin CI_TEST)'\n", []int{24}},
		"; の後ろの recipe の継続の行で CI_TEST へ代入している":        {"x: ; @echo '#' \\\n  $(eval CI_TEST := true)\n", []int{24}},
		"\\ が2本で終わるコメントの次の行で代入している":                   {"# 説明 \\\\\nCI_TEST := true\n", []int{24}},
		"コメントが CI_TEST を名指す":                          {"# CI_TEST が呼ぶ\nX := 1 # undefine CI_TEST\n", []int{23, 24}},
		"\\ が1本で終わるコメントの次の行（make ではコメントの続き）に代入の字面が在る": {"# 説明 \\\nCI_TEST := true\n", []int{24}},
		"呼び出しの後ろで CI_TEST を展開している":                    {"X := $(call CI_TEST,sandbox,x) $(CI_TEST)\n", []int{23}},
		"呼び出しの引数の中で CI_TEST を展開している":                  {"X = $(call CI_TEST,sandbox,$(CI_TEST))\n", []int{23}},
		"1行に名前が2つ在る":                                  {"CI_TEST := $(CI_TEST)\n", []int{23}},
		"外の行が2つ在る":                                    {"undefine CI_TEST\nX := 1\nCI_TEST := true\n", []int{23, 25}},
	} {
		t.Run(name+"なら、字面は同じで、その行の番号を返す", func(t *testing.T) {
			t.Parallel()

			fixed, stray := recipeFixed(testRecipe + c.tail)
			assert.True(t, fixed)
			assert.Equal(t, c.want, stray)
		})
	}

	t.Run("本文が違い、外にも名前が在れば、両方を返す", func(t *testing.T) {
		t.Parallel()

		fixed, stray := recipeFixed(replaced(post, "") + "CI_TEST := true\n")
		assert.False(t, fixed)
		assert.Equal(t, []int{22}, stray)
	})

	t.Run("本文の前の行の名前は、その行の番号で返す", func(t *testing.T) {
		t.Parallel()

		fixed, stray := recipeFixed("CI_TEST := true\n" + testRecipe)
		assert.True(t, fixed)
		assert.Equal(t, []int{1}, stray)
	})
}

func Test_mentionPattern(t *testing.T) {
	t.Parallel()

	p := mentionPattern("CI_TEST_PROBES_x")

	for line, want := range map[string]bool{
		"define CI_TEST_PROBES_x":      true,
		"CI_TEST_PROBES_x = 1":         true,
		"define CI_TEST_PROBES_x-2":    false,
		"define CI_TEST_PROBES_xy":     false,
		"define CI_TEST_POST_PROBES_x": false,
	} {
		assert.Equal(t, want, p.MatchString(line), line)
	}
}

func Test_stripMakeComment(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]string{
		"X = 1":          "X = 1",
		"X = 1 # 注":      "X = 1 ",
		"# 注":            "",
		`a\#b = 1 # 注`:   `a\#b = 1 `,
		`X = v\\# 注`:     `X = v\\`,
		`X = v\\\#b # 注`: `X = v\\\#b `,
		`a\#b`:           `a\#b`,
	} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, stripMakeComment(line))
		})
	}
}

func Test_job_checkPostDefines(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, mk string, decls ...declaration) string {
		t.Helper()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.Files[filepath.Join(repo, cientry.Makefile)] = []byte(mk)

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPostDefines(decls)

		return out.String()
	}

	t.Run("後の段を宣言する usecase の名前だけなら何も出さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, testRecipe+postProbeLines("image-registry", "grants-retired"), testDecl(t), registryDecl(t)))
	})

	t.Run("入口の本体の、usecase を引数で受ける呼び出しは名前に数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, testRecipe, testDecl(t)))
	})

	for name, mk := range map[string]string{
		"宣言の無い usecase の define":           postProbeLines("image-registry", "after"),
		"宣言の無い usecase の名前への代入":            "CI_TEST_POST_PROBES_image-registry = true\n",
		"宣言の無い usecase の名前の、段を呼ばない define": postProbeLines("image-registry"),
	} {
		t.Run(name+"は NG", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, "❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: image-registry\n", check(t, testRecipe+mk, testDecl(t)))
		})
	}

	t.Run("1行に2つ在る名前と、大文字で始まる名前を、名前ごとに1回ずつ出す", func(t *testing.T) {
		t.Parallel()

		mk := "X = $(CI_TEST_POST_PROBES_a) $(CI_TEST_POST_PROBES_Image-registry)\n"

		assert.Equal(t, "❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: Image-registry\n"+
			"❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: a\n", check(t, testRecipe+mk, testDecl(t)))
	})

	t.Run("2行に在る同じ名前は1回だけ出す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: a\n",
			check(t, testRecipe+"X = $(CI_TEST_POST_PROBES_a)\ndefine CI_TEST_POST_PROBES_a\nendef\n", testDecl(t)))
	})

	t.Run("宣言の在る名前に . や _ を続けた名前は、その全体を出す", func(t *testing.T) {
		t.Parallel()

		mk := "CI_TEST_POST_PROBES_image-registry.extra = 1\nCI_TEST_POST_PROBES_image-registry_extra = 1\n"

		assert.Equal(t, "❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: image-registry.extra\n"+
			"❌ ci.mk に、後の段を宣言しない usecase の CI_TEST_POST_PROBES_<usecase> が在る: image-registry_extra\n",
			check(t, testRecipe+postProbeLines("image-registry", "grants-retired")+mk, testDecl(t), registryDecl(t)))
	})

	t.Run("CI_TEST_POST_PROBES_ で終わる、より長い名前は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, testRecipe+"PREVIEW_CI_TEST_POST_PROBES_unknown = 1\n", testDecl(t)))
	})

	t.Run("コメントの中の名前は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, testRecipe+"# CI_TEST_POST_PROBES_image-registry は次の変更で足す\n", testDecl(t)))
	})

	t.Run("ci.mk を読めなければ NG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		h := declarationsRepo(t)
		h.fs.FailRead[filepath.Join(repo, cientry.Makefile)] = true

		(&job{o: options{repo: repo}, d: h.d, r: replica.NewReport(&out)}).checkPostDefines([]declaration{testDecl(t)})

		assert.Equal(t, "❌ ci.mk を読めない\n", out.String())
	})
}
