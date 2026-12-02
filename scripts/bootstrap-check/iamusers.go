package main

import (
	"slices"
	"strconv"
	"strings"
)

// breakGlassPath は、organization-baseline が break-glass の IAM user・group・role に付ける path。
const breakGlassPath = "/break-glass/"

// breakGlassUsers は、organization-baseline が宣言する break-glass の IAM user。
var breakGlassUsers = []string{"break-glass-1", "break-glass-2"}

// iamUser は、list-users の応答の user 1つのうち、判定に使う欄。
type iamUser struct {
	name string
	path string
}

// listUsers は、アカウントの IAM user。読めなければ理由を返す。
func listUsers(q *query) ([]iamUser, string, error) {
	v, reason, err := q.object("iam", "list-users")
	if err != nil || reason != "" {
		return nil, reason, err
	}

	list, ok := items(get(v, "Users"))
	if !ok {
		return nil, "応答を読めない", nil
	}

	users := make([]iamUser, 0, len(list))

	for _, e := range list {
		name, _ := at(e, "UserName").(string)
		path, _ := at(e, "Path").(string)

		if name == "" || path == "" {
			return nil, "応答を読めない", nil
		}

		users = append(users, iamUser{name: name, path: path})
	}

	return users, "", nil
}

// callerCheck は、呼び出し元が IAM user でも root でもないこと。ARN とアカウント ID は出さない。
func callerCheck() check {
	return check{desc: "呼び出し元が IAM user でも root でもない", eval: func(q *query) (verdict, error) {
		v, reason, err := q.object("sts", "get-caller-identity")
		if err != nil || reason != "" {
			return verdict{reason: reason}, err
		}

		arn, _ := v["Arn"].(string)

		switch {
		case arn == "":
			return verdict{reason: "応答を読めない"}, nil
		case strings.Contains(arn, ":user/"):
			return verdict{reason: "IAM user で呼んでいる"}, nil
		case strings.HasSuffix(arn, ":root"):
			return verdict{reason: "root で呼んでいる"}, nil
		}

		return verdict{ok: true}, nil
	}}
}

// declaredUsersCheck は、IAM user が break-glass の宣言の user だけで、宣言の user がすべて在ること。宣言の外の
// user は人が付けた名前なので、数だけを出す。
func declaredUsersCheck() check {
	desc := "IAM user が break-glass の宣言の " + strconv.Itoa(len(breakGlassUsers)) + " つ（path " + breakGlassPath + " の " +
		strings.Join(breakGlassUsers, "・") + "）だけ"

	return check{desc: desc, eval: func(q *query) (verdict, error) {
		users, reason, err := listUsers(q)
		if err != nil || reason != "" {
			return verdict{reason: reason}, err
		}

		var found []string

		undeclared := 0

		for _, u := range users {
			if u.path == breakGlassPath && slices.Contains(breakGlassUsers, u.name) {
				found = append(found, u.name)

				continue
			}

			undeclared++
		}

		var reasons []string

		missing := 0

		for _, name := range breakGlassUsers {
			if !slices.Contains(found, name) {
				missing++
			}
		}

		if missing > 0 {
			reasons = append(reasons, "宣言の user のうち "+strconv.Itoa(missing)+" つが無い")
		}

		if undeclared > 0 {
			reasons = append(reasons, "宣言の外の user が "+strconv.Itoa(undeclared)+" つ在る")
		}

		if len(reasons) > 0 {
			return verdict{reason: strings.Join(reasons, "、")}, nil
		}

		return verdict{ok: true}, nil
	}}
}

// noAccessKeysCheck は、どの IAM user もアクセスキーを持たないこと。user が1つも無ければ、break-glass の user も
// 無いので確かめられないとする。user の名前は出さない。
func noAccessKeysCheck() check {
	return check{desc: "どの IAM user もアクセスキーを持たない", eval: func(q *query) (verdict, error) {
		users, reason, err := listUsers(q)
		if err != nil || reason != "" {
			return verdict{reason: "IAM user の一覧を読めない: " + reason}, err
		}

		if len(users) == 0 {
			return verdict{reason: "IAM user が1つも無い"}, nil
		}

		withKeys := 0

		for _, u := range users {
			v, reason, err := q.object("iam", "list-access-keys", "--user-name", u.name)
			if err != nil || reason != "" {
				return verdict{reason: reason}, err
			}

			keys, ok := items(get(v, "AccessKeyMetadata"))
			if !ok {
				return verdict{reason: "応答を読めない"}, nil
			}

			if len(keys) > 0 {
				withKeys++
			}
		}

		if withKeys > 0 {
			return verdict{reason: "アクセスキーを持つ user が " + strconv.Itoa(withKeys) + " つ在る"}, nil
		}

		return verdict{ok: true}, nil
	}}
}

// unassignedMFACheck は、どの主体にも割り当てられていない仮想 MFA デバイスが無いこと。シリアル番号は出さない。
func unassignedMFACheck() check {
	return check{desc: "割り当てられていない仮想 MFA デバイスが無い", eval: func(q *query) (verdict, error) {
		v, reason, err := q.object("iam", "list-virtual-mfa-devices", "--assignment-status", "Unassigned")
		if err != nil || reason != "" {
			return verdict{reason: reason}, err
		}

		devices, ok := items(get(v, "VirtualMFADevices"))

		switch {
		case !ok:
			return verdict{reason: "応答を読めない"}, nil
		case len(devices) > 0:
			return verdict{reason: strconv.Itoa(len(devices)) + " つ在る"}, nil
		}

		return verdict{ok: true}, nil
	}}
}

// iamUsersSteps は、IAM user とアクセスキーが break-glass の宣言のほかに無いことの確認の表。Credential report は
// 生成が書き込みに当たるので使わず、同じ事実を一覧と summary から読む。
func iamUsersSteps() []step {
	return []step{
		checkStep(callerCheck()),
		checkStep(declaredUsersCheck()),
		checkStep(expectJSON("root にアクセスキーが無い", func(v map[string]any) bool {
			return at(v, "SummaryMap", "AccountAccessKeysPresent") == float64(0)
		}, "iam", "get-account-summary")),
		checkStep(expectJSON("root に MFA が在る", func(v map[string]any) bool {
			return at(v, "SummaryMap", "AccountMFAEnabled") == float64(1)
		}, "iam", "get-account-summary")),
		checkStep(unassignedMFACheck()),
		checkStep(noAccessKeysCheck()),
	}
}
