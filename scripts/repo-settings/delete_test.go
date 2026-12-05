package main

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_deleteRuleset(t *testing.T) {
	t.Parallel()

	const deletePath = "DELETE /repos/o/r/rulesets/42"

	t.Run("宣言に無い名前がちょうど1件なら、その id を消す", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 7, "name": "common", "source_type": "Repository"}, {"id": 42, "name": "old", "source_type": "Repository"}]`),
			deletePath:         {status: http.StatusNoContent},
		})
		var out bytes.Buffer
		require.NoError(t, deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &out))
		require.Len(t, f.writes(), 1)
		assert.Equal(t, http.MethodDelete, f.writes()[0].method)
		assert.Equal(t, "✅ o/r の ruleset old（42）を消しました\n", out.String())
	})

	t.Run("宣言に在る名前なら、問い合わせずに errDeclaredRuleset", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{})
		err := deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "common", &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclaredRuleset)
		assert.Equal(t, 0, requestCount(f))
	})

	t.Run("名前に当たるものが0件なら、消さずに errRulesetMissing", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 7, "name": "common", "source_type": "Repository"}]`),
		})
		err := deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &bytes.Buffer{})
		require.ErrorIs(t, err, errRulesetMissing)
		assert.Empty(t, f.writes())
	})

	t.Run("名前に当たるものが2件なら、消さずに errAmbiguousRuleset", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 42, "name": "old", "source_type": "Repository"}, {"id": 43, "name": "old", "source_type": "Repository"}]`),
		})
		err := deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &bytes.Buffer{})
		require.ErrorIs(t, err, errAmbiguousRuleset)
		assert.Empty(t, f.writes())
	})

	t.Run("組織から継いだ同じ名前の ruleset は数えない", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 41, "name": "old", "source_type": "Organization"}, {"id": 42, "name": "old", "source_type": "Repository"}]`),
			deletePath:         {status: http.StatusNoContent},
		})
		require.NoError(t, deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &bytes.Buffer{}))
		require.Len(t, f.writes(), 1)
	})

	t.Run("source_type の無い要素があれば、消さずに errUnexpectedResponse", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 42, "name": "old"}]`),
		})
		err := deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &bytes.Buffer{})
		require.ErrorIs(t, err, errUnexpectedResponse)
		assert.Empty(t, f.writes())
	})

	t.Run("一覧が読めなければ、消さずに errHTTP", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): {status: http.StatusForbidden, body: "x"},
		})
		err := deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &bytes.Buffer{})
		require.ErrorIs(t, err, errHTTP)
		assert.Empty(t, f.writes())
	})

	t.Run("宣言を読めなければ、問い合わせずに失敗する", func(t *testing.T) {
		t.Parallel()
		f, c := newFakeGitHub(t, map[string]fakeResponse{})
		require.Error(t, deleteRuleset(context.Background(), t.TempDir(), c, repo, "old", &bytes.Buffer{}))
		assert.Equal(t, 0, requestCount(f))
	})

	t.Run("消す要求が失敗すれば errHTTP", func(t *testing.T) {
		t.Parallel()
		_, c := newFakeGitHub(t, map[string]fakeResponse{
			rulesetListPath(1): ok(`[{"id": 42, "name": "old", "source_type": "Repository"}]`),
			deletePath:         {status: http.StatusForbidden, body: "x"},
		})
		var out bytes.Buffer
		require.ErrorIs(t, deleteRuleset(context.Background(), writeRepo(t, syncedCommon), c, repo, "old", &out), errHTTP)
		assert.Empty(t, out.String())
	})
}
