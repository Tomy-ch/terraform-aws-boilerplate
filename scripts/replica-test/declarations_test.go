package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const repo = "/repo"

// otherDeclJSON は、接頭辞 itzz の、Bucket 1つだけを作る usecase の宣言。
const otherDeclJSON = `{"usecase":"other","name_prefix":"itzz","project_max_length":16,
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-other","output":"bucket_name"}],"delete":"none"}},
"residue":[],"probes":["check"],"destroy":["clean"]}`

func fixturePath(usecase string) string {
	return filepath.Join(repo, "usecases", usecase, "tests", "integration", "replica", "main.tf")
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
	h.fs.files[filepath.Join(repo, declarationsDir, "state-backend.json")] = []byte(declJSON)
	h.fs.files[fixturePath("state-backend")] = []byte("x")
	h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"}}}}}`)
	h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend"), nil }

	return h
}

// withOther は、2つ目の usecase（other）の宣言・fixture・Policy Test の宣言・入口を足す。
func withOther(h *harness) {
	h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(otherDeclJSON)
	h.fs.files[fixturePath("other")] = []byte("x")
	h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
	h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend", "other"), nil }
}

func runDeclarations(h *harness) (int, string) {
	var out bytes.Buffer

	code := execute([]string{"declarations", "-repo", repo}, &out, h.d)

	return code, out.String()
}

func Test_job_declarations(t *testing.T) {
	t.Parallel()

	t.Run("揃ったリポジトリは 0 で、aws も terraform も起動せず、結果も書かない", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		before := len(h.fs.files)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "✅ 期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: state-backend\n", out)
		assert.Empty(t, h.aws.calls)
		assert.Len(t, h.fs.files, before)
	})

	t.Run("2つの usecase が揃っていれば 0", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		withOther(h)

		code, out := runDeclarations(h)
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, ": other state-backend\n")
	})

	for name, edit := range map[string]func(h *harness){
		"宣言の置き場が無い": func(h *harness) { delete(h.fs.files, filepath.Join(repo, declarationsDir, "state-backend.json")) },
		"置き場を読めない":  func(h *harness) { h.fs.failRead[filepath.Join(repo, declarationsDir)] = true },
		".json でない file が在る": func(h *harness) {
			h.fs.files[filepath.Join(repo, declarationsDir, "state-backend.json.bak")] = []byte(declJSON)
		},
		"読めない宣言が在る": func(h *harness) { h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(`{`) },
		"古い形の宣言が在る": func(h *harness) {
			h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(`{"usecase":"other","name_prefix":"itzz","present":{"s3-bucket":1}}`)
		},
		"Policy Test の宣言が無い":   func(h *harness) { delete(h.fs.files, filepath.Join(repo, policyDeclFile)) },
		"Policy Test の宣言に表が無い": func(h *harness) { h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{}}`) },
		"ci.mk を読めない": func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, errors.New("x") }
		},
	} {
		t.Run(name+"なら、判定できない（2）", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			edit(h)

			code, out := runDeclarations(h)
			assert.Equal(t, 2, code, out)
			assert.NotContains(t, out, "✅")
		})
	}

	for name, c := range map[string]struct {
		edit func(h *harness)
		want string
	}{
		"file の名前が usecase と違う": {func(h *harness) {
			h.fs.files[filepath.Join(repo, declarationsDir, "state.json")] = h.fs.files[filepath.Join(repo, declarationsDir, "state-backend.json")]
			delete(h.fs.files, filepath.Join(repo, declarationsDir, "state-backend.json"))
		}, "❌ 宣言の file の名前が <usecase>.json でない: state-backend\n"},
		"接頭辞が前方一致": {func(h *harness) {
			withOther(h)
			h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"itzz"`, `"itsbx"`, 1))
		}, "❌ 宣言の接頭辞が、同じか、片方が他方の前方一致: other と state-backend\n"},
		"接頭辞が同じ": {func(h *harness) {
			withOther(h)
			h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"itzz"`, `"itsb"`, 1))
		}, "❌ 宣言の接頭辞が、同じか、片方が他方の前方一致: other と state-backend\n"},
		"Policy Test の宣言に無い usecase": {func(h *harness) {
			withOther(h)
			h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"Policy Test の宣言と接頭辞が違う": {func(h *harness) {
			h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itzz"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"Policy Test の宣言にだけ在る usecase": {func(h *harness) {
			h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(`{"policy_plan":{"deployment_identity":{"replica_usecases":{"state-backend":{"prefix":"itsb"},"other":{"prefix":"itzz"}}}}}`)
		}, "❌ 宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う\n"},
		"検証の入口の無い usecase": {func(h *harness) {
			withOther(h)
			h.d.ciEntries = func(string) ([]cientry.Entry, error) {
				return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Cleanup}, Usecase: "other"}), nil
			}
		}, "❌ 宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う\n"},
		"掃除の入口の無い usecase": {func(h *harness) {
			withOther(h)
			h.d.ciEntries = func(string) ([]cientry.Entry, error) {
				return append(entries("state-backend"), cientry.Entry{Kind: cientry.Kind{Name: cientry.Test}, Usecase: "other"}), nil
			}
		}, "❌ 宣言の usecase の集合が、ci.mk の ci-cleanup-<env>-<usecase> の入口の usecase と違う\n"},
		"宣言の無い usecase の入口": {func(h *harness) {
			h.d.ciEntries = func(string) ([]cientry.Entry, error) { return entries("state-backend", "other"), nil }
		}, "❌ 宣言の usecase の集合が、ci.mk の ci-test-<env>-<usecase> の入口の usecase と違う\n"},
		"fixture の無い usecase": {func(h *harness) { delete(h.fs.files, fixturePath("state-backend")) },
			"❌ usecase の検証の fixture（usecases/<usecase>/tests/integration/replica）が無い: state-backend\n"},
		"state-backend のほかの usecase が、版を消す3段を宣言": {func(h *harness) {
			withOther(h)
			h.fs.files[filepath.Join(repo, declarationsDir, "other.json")] = []byte(strings.Replace(otherDeclJSON, `"destroy":["clean"]`, `"destroy":["not-empty","empty-versions","clean"]`, 1))
		}, "❌ 版を消す destroy の3段を宣言できるのは state-backend だけ: other\n"},
		"state-backend の宣言から role が落ちた": {func(h *harness) {
			i, j := strings.Index(declJSON, `"iam-role":`), strings.Index(declJSON, `"residue":`)
			d := strings.TrimSuffix(strings.TrimSpace(declJSON[:i]), ",") + "},\n" + declJSON[j:]
			h.fs.files[filepath.Join(repo, declarationsDir, "state-backend.json")] = []byte(d)
		}, "❌ state-backend の宣言の種類と数が、fixture が作る資源（Bucket 3・鍵 2・alias 2・role 4）と違う\n"},
		"state-backend の宣言の Bucket が2つ": {func(h *harness) {
			d := strings.Replace(declJSON, `,`+"\n"+`{"name":"sandbox-tfapply","output":"apply_output_bucket_name"}`, ``, 1)
			h.fs.files[filepath.Join(repo, declarationsDir, "state-backend.json")] = []byte(d)
		}, "❌ state-backend の宣言の種類と数が、fixture が作る資源（Bucket 3・鍵 2・alias 2・role 4）と違う\n"},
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
}

func Test_job_checkDeclaration(t *testing.T) {
	t.Parallel()

	check := func(h *harness, d declaration) string {
		var out bytes.Buffer

		(&job{o: options{repo: repo}, d: h.d, r: &report{out: &out}}).checkDeclaration(d)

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
		assert.Contains(t, check(declarationsRepo(t), d), "state-backend の宣言の種類と数が")
	})
}

func Test_job_checkPolicyPrefixes(t *testing.T) {
	t.Parallel()

	check := func(h *harness, prefixes map[string]string) (string, error) {
		var out bytes.Buffer

		err := (&job{o: options{repo: repo}, d: h.d, r: &report{out: &out}}).checkPolicyPrefixes(prefixes)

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
		t.Run("Policy Test の宣言が"+name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			h := declarationsRepo(t)
			h.fs.files[filepath.Join(repo, policyDeclFile)] = []byte(raw)

			_, err := check(h, map[string]string{"state-backend": "itsb"})
			require.ErrorIs(t, err, errPrecondition)
		})
	}
}

func Test_job_checkEntries(t *testing.T) {
	t.Parallel()

	check := func(h *harness, usecases ...string) (string, error) {
		var out bytes.Buffer

		err := (&job{o: options{repo: repo}, d: h.d, r: &report{out: &out}}).checkEntries(usecases)

		return out.String(), err
	}

	t.Run("検証と掃除の入口の usecase が宣言と同じなら何も出さない", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), "state-backend")
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("入口の無い usecase は、検証と掃除の両方で NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(declarationsRepo(t), "other", "state-backend")
		require.NoError(t, err)
		assert.Equal(t, 2, strings.Count(out, "❌"))
	})

	t.Run("入口が1件も無ければ NG", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, nil }

		out, err := check(h, "state-backend")
		require.NoError(t, err)
		assert.Equal(t, 2, strings.Count(out, "❌"))
	})

	t.Run("ci.mk を読めなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := declarationsRepo(t)
		h.d.ciEntries = func(string) ([]cientry.Entry, error) { return nil, errors.New("x") }

		_, err := check(h, "state-backend")
		require.ErrorIs(t, err, errPrecondition)
	})
}
