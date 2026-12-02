package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	principalsName = "/tabp/organization-baseline/identity-center-principals"
	getPrincipals  = "ssm get-parameter --name " + principalsName
	aliceID        = "90676d1234-11111111-aaaa-bbbb-cccc-111111111111"
	opsID          = "22222222-dddd-eeee-ffff-222222222222"
	wantPrincipals = `{"users":{"owner":"` + aliceID + `"},"groups":{"operators":"` + opsID + `"}}`
	getOpsGroupID  = `identitystore get-group-id --identity-store-id d-1 --alternate-identifier {"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"ops"}}`
)

func putPrincipalsCall(value string) string {
	return "ssm put-parameter --name " + principalsName + " --type String --overwrite --value " + value
}

func principalsResponse(value string) awsResult {
	return ok(`{"Parameter":{"Name":"` + principalsName + `","Value":"` + strings.ReplaceAll(value, `"`, `\"`) + `"}}`)
}

// principalsWorld は、alice と ops が Identity Center に在り、parameter が current（空なら無い）の世界。
// written を置く書き込みが通った後は、読み直しが written を返す。
func principalsWorld(t *testing.T, current, written string) *fakeAWS {
	t.Helper()

	param := fail(t, notFound)
	if current != "" {
		param = principalsResponse(current)
	}

	f := newFakeAWS(t, map[string]awsResult{
		listSSO:                    ok(ssoJSON),
		getUserID:                  ok(`{"IdentityStoreId":"d-1","UserId":"` + aliceID + `"}`),
		getOpsGroupID:              ok(`{"IdentityStoreId":"d-1","GroupId":"` + opsID + `"}`),
		getPrincipals:              param,
		putPrincipalsCall(written): ok(`{"Version":2}`),
	})
	f.onWrite(putPrincipalsCall(written), map[string]awsResult{getPrincipals: principalsResponse(written)})

	return f
}

func principalsOptions(users, groups string) options {
	o := testOptions()
	o.users, o.groups = users, groups

	return o
}

func Test_principalsParameter(t *testing.T) {
	t.Parallel()

	t.Run("internal/access の data source と同じ名前", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, principalsName, principalsParameter("tabp"))
	})
}

func Test_principalIDs_equal(t *testing.T) {
	t.Parallel()

	a := principalIDs{Users: map[string]string{"owner": "u"}, Groups: map[string]string{"operators": "g"}}

	t.Run("users と groups がともに同じなら等しい", func(t *testing.T) {
		t.Parallel()
		assert.True(t, a.equal(principalIDs{Users: map[string]string{"owner": "u"}, Groups: map[string]string{"operators": "g"}}))
	})

	t.Run("groups だけが違えば等しくない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, a.equal(principalIDs{Users: map[string]string{"owner": "u"}, Groups: map[string]string{"operators": "x"}}))
	})

	t.Run("users の値だけが違えば等しくない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, a.equal(principalIDs{Users: map[string]string{"owner": "x"}, Groups: map[string]string{"operators": "g"}}))
	})

	t.Run("nil の map と空の map は等しい", func(t *testing.T) {
		t.Parallel()
		assert.True(t, principalIDs{}.equal(principalIDs{Users: map[string]string{}, Groups: map[string]string{}}))
	})

	t.Run("users の label が違えば等しくない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, a.equal(principalIDs{Users: map[string]string{"admin": "u"}, Groups: map[string]string{"operators": "g"}}))
	})
}

func Test_parsePrincipalSpec(t *testing.T) {
	t.Parallel()

	t.Run("label=名前 の並びを label から名前へ読む", func(t *testing.T) {
		t.Parallel()

		got, err := parsePrincipalSpec("owner=alice,ops-2=Alice Example")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"owner": "alice", "ops-2": "Alice Example"}, got)
	})

	t.Run("空なら空の map", func(t *testing.T) {
		t.Parallel()

		got, err := parsePrincipalSpec("")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("名前の中の = は名前の一部として読む", func(t *testing.T) {
		t.Parallel()

		got, err := parsePrincipalSpec("owner=a=b")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"owner": "a=b"}, got)
	})

	for name, spec := range map[string]string{
		"= が無い":          "owner",
		"名前が空":           "owner=",
		"名前の前後に空白":       "owner= alice",
		"空の要素（末尾の ,）":    "owner=alice,",
		"label が大文字で始まる": "Owner=alice",
		"label が数字で始まる":  "1owner=alice",
		"label が33文字":    strings.Repeat("a", 33) + "=alice",
		"label に _":      "own_er=alice",
		"同じ label が2回":   "owner=alice,owner=bob",
		"label が空":       "=alice",
		"区切りだけ":          ",",
		"途中の空の要素":        "owner=alice,,ops=bob",
		"名前の後ろに空白":       "owner=alice ",
	} {
		t.Run(name+"なら errPrincipalSpec", func(t *testing.T) {
			t.Parallel()

			_, err := parsePrincipalSpec(spec)
			require.ErrorIs(t, err, errPrincipalSpec)
		})
	}

	t.Run("label がちょうど32文字なら受ける", func(t *testing.T) {
		t.Parallel()

		_, err := parsePrincipalSpec(strings.Repeat("a", 32) + "=alice")
		require.NoError(t, err)
	})
}

func Test_identityStoreID(t *testing.T) {
	t.Parallel()

	t.Run("ACTIVE のインスタンスがただ1つなら、その identity store の ID", func(t *testing.T) {
		t.Parallel()

		got, err := identityStoreID(testOptions(), testClient(newFakeAWS(t, map[string]awsResult{listSSO: ok(ssoJSON)})))
		require.NoError(t, err)
		assert.Equal(t, "d-1", got)
	})

	for name, instances := range map[string]string{
		"インスタンスが無い":               `[]`,
		"インスタンスが2つ":               `[{"IdentityStoreId":"d-1","Status":"ACTIVE"},{"IdentityStoreId":"d-2","Status":"ACTIVE"}]`,
		"ACTIVE でない":              `[{"IdentityStoreId":"d-1","Status":"CREATE_IN_PROGRESS"}]`,
		"identity store の ID が無い": `[{"Status":"ACTIVE"}]`,
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err := identityStoreID(testOptions(), testClient(newFakeAWS(t, map[string]awsResult{listSSO: ok(`{"Instances":` + instances + `}`)})))
			require.ErrorIs(t, err, errPrecondition)
		})
	}

	t.Run("list-instances が失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := identityStoreID(testOptions(), testClient(newFakeAWS(t, map[string]awsResult{listSSO: fail(t, "AccessDeniedException")})))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_resolvePrincipal(t *testing.T) {
	t.Parallel()

	t.Run("user は userName で引き、UserId を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getUserID: ok(`{"UserId":"` + aliceID + `"}`)})
		id, found, err := resolvePrincipal(testClient(f), "d-1", false, "alice")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, aliceID, id)
	})

	t.Run("group は displayName で引き、GroupId を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getOpsGroupID: ok(`{"GroupId":"` + opsID + `"}`)})
		id, found, err := resolvePrincipal(testClient(f), "d-1", true, "ops")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, opsID, id)
	})

	t.Run("ResourceNotFoundException なら found が false", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getOpsGroupID: fail(t, "An error occurred (ResourceNotFoundException) when calling the GetGroupId operation")})
		_, found, err := resolvePrincipal(testClient(f), "d-1", true, "ops")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("応答に ID が無ければ found が false", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getOpsGroupID: ok(`{"UserId":"` + aliceID + `"}`)})
		_, found, err := resolvePrincipal(testClient(f), "d-1", true, "ops")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("ほかの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getUserID: fail(t, "AccessDeniedException")})
		_, _, err := resolvePrincipal(testClient(f), "d-1", false, "alice")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_readPrincipals(t *testing.T) {
	t.Parallel()

	t.Run("users と groups を読む", func(t *testing.T) {
		t.Parallel()

		got, found, err := readPrincipals(testClient(newFakeAWS(t, map[string]awsResult{getPrincipals: principalsResponse(wantPrincipals)})), "tabp")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, principalIDs{Users: map[string]string{"owner": aliceID}, Groups: map[string]string{"operators": opsID}}, got)
	})

	t.Run("空の users と groups も読む", func(t *testing.T) {
		t.Parallel()

		got, found, err := readPrincipals(testClient(newFakeAWS(t, map[string]awsResult{getPrincipals: principalsResponse(`{"users":{},"groups":{}}`)})), "tabp")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Empty(t, got.Users)
		assert.Empty(t, got.Groups)
	})

	t.Run("ParameterNotFound 以外の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, _, err := readPrincipals(testClient(newFakeAWS(t, map[string]awsResult{getPrincipals: fail(t, "AccessDeniedException")})), "tabp")
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("無ければ found が false", func(t *testing.T) {
		t.Parallel()

		_, found, err := readPrincipals(testClient(newFakeAWS(t, map[string]awsResult{getPrincipals: fail(t, notFound)})), "tabp")
		require.NoError(t, err)
		assert.False(t, found)
	})

	for name, value := range map[string]string{
		"JSON でない":           `broken`,
		"groups が無い":         `{"users":{}}`,
		"余分な key が在る":        `{"users":{},"groups":{},"x":{}}`,
		"users が null":       `{"users":null,"groups":{}}`,
		"値が文字列でない":           `{"users":{"owner":1},"groups":{}}`,
		"users が object でない": `{"users":[],"groups":{}}`,
		"groups が null":      `{"users":{},"groups":null}`,
		"値が object":          `{"users":{"owner":{}},"groups":{}}`,
		"users だけで key が2つ":  `{"users":{},"x":{}}`,
	} {
		t.Run(name+"なら errParameterUnreadable", func(t *testing.T) {
			t.Parallel()

			_, found, err := readPrincipals(testClient(newFakeAWS(t, map[string]awsResult{getPrincipals: principalsResponse(value)})), "tabp")
			require.ErrorIs(t, err, errParameterUnreadable)
			assert.True(t, found)
		})
	}
}

func Test_putPrincipals(t *testing.T) {
	t.Parallel()

	put := func(t *testing.T, f *fakeAWS, o options, input string) (string, error) {
		t.Helper()

		term, out := tty(input)
		err := putPrincipals(o, testClient(f, "ssm put-parameter"), term)

		return out.String(), err
	}

	t.Run("parameter が無ければ、名前から引いた ID で置き、読み直す", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		out, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.NoError(t, err)
		assert.Equal(t, []string{putPrincipalsCall(wantPrincipals)}, f.writes())
		assert.Contains(t, out, "  + users.owner: "+aliceID+"\n")
		assert.Contains(t, out, "  + groups.operators: "+opsID+"\n")
		assert.Contains(t, out, "✅ "+principalsName+" を置き")
	})

	t.Run("在る parameter を --overwrite で置き直し、変わった ID と消える label を差分に示す", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, `{"users":{"owner":"old","former":"x"},"groups":{"operators":"`+opsID+`"}}`, wantPrincipals)
		out, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "  ~ users.owner: old → "+aliceID+"\n")
		assert.Contains(t, out, "  - users.former: x\n")
		assert.Contains(t, out, "    groups.operators: "+opsID+"\n")
		assert.Contains(t, out, "⚠️ 1 件の label を parameter から消します")
		assert.Equal(t, []string{putPrincipalsCall(wantPrincipals)}, f.writes())
	})

	t.Run("消す label が無ければ、消す警告を出さない", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		out, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.NoError(t, err)
		assert.NotContains(t, out, "消します")
	})

	t.Run("-groups が無ければ groups を空の object で置く", func(t *testing.T) {
		t.Parallel()

		want := `{"users":{"owner":"` + aliceID + `"},"groups":{}}`
		f := principalsWorld(t, "", want)
		_, err := put(t, f, principalsOptions("owner=alice", ""), "tabp\n")
		require.NoError(t, err)
		assert.Equal(t, []string{putPrincipalsCall(want)}, f.writes())
	})

	t.Run("既に入力どおりなら、確認を問わずに書かない", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, wantPrincipals, wantPrincipals)
		out, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "")
		require.NoError(t, err)
		assert.Empty(t, f.writes())
		assert.Contains(t, out, "既に入力どおり")
		assert.NotContains(t, out, "project の名前")
	})

	t.Run("今の値が読めなければ、知らせて入力だけで置き直す", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "broken", wantPrincipals)
		out, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "今の parameter の値を読めない")
		assert.Contains(t, out, "  + users.owner: "+aliceID+"\n")
		assert.Equal(t, []string{putPrincipalsCall(wantPrincipals)}, f.writes())
	})

	t.Run("読み直しが書いた値と違えば errVerify", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		f.onWrite(putPrincipalsCall(wantPrincipals), map[string]awsResult{getPrincipals: principalsResponse(`{"users":{},"groups":{}}`)})
		_, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.ErrorIs(t, err, errVerify)
	})

	refused := map[string]struct {
		users, groups, input string
		want                 error
	}{
		"確認の入力が project の名前でなければ errNotConfirmed":        {"owner=alice", "operators=ops", "yes\n", errNotConfirmed},
		"確認の入力が尽きていれば errNoInput":                        {"owner=alice", "operators=ops", "", errNoInput},
		"user が Identity Center に無ければ errPrecondition":   {"owner=nobody", "operators=ops", "tabp\n", errPrecondition},
		"group が Identity Center に無ければ errPrecondition":  {"owner=alice", "operators=nobody", "tabp\n", errPrecondition},
		"同じ label が user と group の両方なら errPrincipalSpec": {"owner=alice", "owner=ops", "tabp\n", errPrincipalSpec},
		"-users の形が違えば errPrincipalSpec":                 {"Owner=alice", "", "tabp\n", errPrincipalSpec},
		"-groups の形が違えば errPrincipalSpec":                {"owner=alice", "operators", "tabp\n", errPrincipalSpec},
	}
	early := map[string]struct{ users, groups string }{
		"-users が空":                   {"", "operators=ops"},
		"-users の形が違う":                {"Owner=alice", ""},
		"同じ label が user と group の両方": {"owner=alice", "owner=ops"},
	}
	for name, tc := range early {
		t.Run(name+"なら、AWS を呼ばずに errPrincipalSpec", func(t *testing.T) {
			t.Parallel()

			f := principalsWorld(t, "", wantPrincipals)
			_, err := put(t, f, principalsOptions(tc.users, tc.groups), "tabp\n")
			require.ErrorIs(t, err, errPrincipalSpec)
			assert.Empty(t, f.ops())
		})
	}

	failing := map[string]struct {
		key  string
		resp func(t *testing.T) awsResult
		want error
	}{
		"Identity Center のインスタンスが無ければ errPrecondition": {listSSO, func(*testing.T) awsResult { return ok(`{"Instances":[]}`) }, errPrecondition},
		"user の引きが AccessDenied なら errAWSFailed":       {getUserID, func(t *testing.T) awsResult { return fail(t, "AccessDeniedException") }, errAWSFailed},
		"今の parameter が AccessDenied なら errAWSFailed":  {getPrincipals, func(t *testing.T) awsResult { return fail(t, "AccessDeniedException") }, errAWSFailed},
		"引いた ID の形が違えば errAWSResponse":                 {getUserID, func(*testing.T) awsResult { return ok(`{"UserId":"not-an-id"}`) }, errAWSResponse},
	}
	for name, tc := range failing {
		t.Run(name+"、書かない", func(t *testing.T) {
			t.Parallel()

			f := principalsWorld(t, "", wantPrincipals)
			f.responses[tc.key] = tc.resp(t)
			_, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("2つの label が同じ user を指せば、書かずに errPrincipalSpec", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		_, err := put(t, f, principalsOptions("owner=alice,second=alice", ""), "tabp\n")
		require.ErrorIs(t, err, errPrincipalSpec)
		assert.Empty(t, f.writes())
	})

	t.Run("欠けた主体が user か group かをエラーに含める", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		f.responses[getOpsGroupID] = fail(t, "ResourceNotFoundException")
		_, err := put(t, f, principalsOptions("owner=alice", "operators=ops"), "tabp\n")
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "group ops は")
	})

	for name, tc := range refused {
		t.Run(name+"、書かない", func(t *testing.T) {
			t.Parallel()

			f := principalsWorld(t, "", wantPrincipals)
			f.responses[`identitystore get-user-id --identity-store-id d-1 --alternate-identifier {"UniqueAttribute":{"AttributePath":"userName","AttributeValue":"nobody"}}`] = fail(t, "ResourceNotFoundException")
			f.responses[`identitystore get-group-id --identity-store-id d-1 --alternate-identifier {"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"nobody"}}`] = fail(t, "ResourceNotFoundException")
			_, err := put(t, f, principalsOptions(tc.users, tc.groups), tc.input)
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("端末でなければ、書かずに errNotTerminal", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		term := newTerminal(strings.NewReader("tabp\n"), &bytes.Buffer{}, false)
		require.ErrorIs(t, putPrincipals(principalsOptions("owner=alice", "operators=ops"), testClient(f, "ssm put-parameter"), term), errNotTerminal)
		assert.Empty(t, f.writes())
	})
}

func Test_writePrincipals(t *testing.T) {
	t.Parallel()

	p := principalIDs{Users: map[string]string{"owner": aliceID}, Groups: map[string]string{"operators": opsID}}

	t.Run("--overwrite で置き、読み直して一致を確かめる", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		require.NoError(t, writePrincipals(testClient(f, "ssm put-parameter"), "tabp", p))
		assert.Equal(t, []string{putPrincipalsCall(wantPrincipals)}, f.writes())
	})

	t.Run("書き込みが失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		f.responses[putPrincipalsCall(wantPrincipals)] = fail(t, "AccessDeniedException")
		require.ErrorIs(t, writePrincipals(testClient(f, "ssm put-parameter"), "tabp", p), errAWSFailed)
	})

	t.Run("読み直しの値が読めなければ errParameterUnreadable", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		f.onWrite(putPrincipalsCall(wantPrincipals), map[string]awsResult{getPrincipals: principalsResponse("broken")})
		require.ErrorIs(t, writePrincipals(testClient(f, "ssm put-parameter"), "tabp", p), errParameterUnreadable)
	})

	t.Run("読み直しで無ければ errVerify", func(t *testing.T) {
		t.Parallel()

		f := principalsWorld(t, "", wantPrincipals)
		f.onWrite(putPrincipalsCall(wantPrincipals), map[string]awsResult{getPrincipals: fail(t, notFound)})
		require.ErrorIs(t, writePrincipals(testClient(f, "ssm put-parameter"), "tabp", p), errVerify)
	})
}

func Test_printPrincipalsDiff(t *testing.T) {
	t.Parallel()

	t.Run("users と groups の順に、足す・消す・変わる・同じを label の順で示す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printPrincipalsDiff(&out, "n",
			principalIDs{Users: map[string]string{"b": "1", "c": "2"}, Groups: map[string]string{"g": "3"}},
			principalIDs{Users: map[string]string{"a": "0", "b": "9", "c": "2"}, Groups: map[string]string{}})
		assert.Equal(t, "# n に書き込む差分\n  + users.a: 0\n  ~ users.b: 1 → 9\n    users.c: 2\n  - groups.g: 3\n", out.String())
	})

	t.Run("今の値が無ければ、すべてを足す差分として示す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printPrincipalsDiff(&out, "n", principalIDs{}, principalIDs{Users: map[string]string{"a": "0"}, Groups: map[string]string{"g": "1"}})
		assert.Equal(t, "# n に書き込む差分\n  + users.a: 0\n  + groups.g: 1\n", out.String())
	})
}

func Test_removed(t *testing.T) {
	t.Parallel()

	t.Run("cur に在って want に無い key だけを数える", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 2, removed(map[string]string{"a": "1", "b": "2", "c": "3"}, map[string]string{"a": "9", "d": "4"}))
	})

	t.Run("cur が nil なら0", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 0, removed(nil, map[string]string{"a": "1"}))
	})
}
