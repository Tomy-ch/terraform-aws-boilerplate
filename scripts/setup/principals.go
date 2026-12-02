package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// labelPattern は、usecases/organization-baseline の identity_center の label の形（variables.tf の validation と同じ）。
	labelPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// idPattern は、Identity Store の ID の形（internal/access の postcondition と、Provider が principal_id に課す形）。
	idPattern = regexp.MustCompile(`^([0-9a-f]{10}-|)[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

	errPrincipalSpec    = xerrors.New("label=名前 を , で区切った並びにしてください")
	errPrincipalMissing = xerrors.New("Identity Center に在りません")
)

// principalsParameter は、割当の主体の parameter の名前（internal/access の data source と同じ）。
func principalsParameter(project string) string {
	return "/" + project + "/organization-baseline/identity-center-principals"
}

// principalIDs は、parameter の値。key は label、値は Identity Store の ID。
type principalIDs struct {
	Users  map[string]string `json:"users"`
	Groups map[string]string `json:"groups"`
}

func (p principalIDs) equal(q principalIDs) bool {
	return maps.Equal(p.Users, q.Users) && maps.Equal(p.Groups, q.Groups)
}

// parsePrincipalSpec は、"<label>=<名前>[,<label>=<名前>...]" を label から名前へ読む。空なら空の map。
func parsePrincipalSpec(s string) (map[string]string, error) {
	out := map[string]string{}
	if s == "" {
		return out, nil
	}

	for item := range strings.SplitSeq(s, ",") {
		label, name, ok := strings.Cut(item, "=")
		switch {
		case !ok || name == "" || strings.TrimSpace(name) != name:
			return nil, xerrors.Wrap(errPrincipalSpec, item)
		case !labelPattern.MatchString(label):
			return nil, xerrors.Wrap(errPrincipalSpec, "label "+label+" は英小文字で始まり英小文字・数字・ハイフンだけの32文字以内にしてください")
		}

		if _, dup := out[label]; dup {
			return nil, xerrors.Wrap(errPrincipalSpec, "label "+label+" が2回あります")
		}

		out[label] = name
	}

	return out, nil
}

// identityStoreID は、region のただ1つの ACTIVE のインスタンスの identity store の ID。無ければ errPrecondition。
func identityStoreID(o options, c *client) (string, error) {
	instances, err := readSSOInstances(c)
	if err != nil {
		return "", err
	}

	if len(instances) != 1 || instances[0].IdentityStoreID == "" || instances[0].Status != "ACTIVE" {
		return "", xerrors.Wrapf(errPrecondition, "%s に ACTIVE の Identity Center のインスタンスがただ1つ在りません（%d 件）", o.region, len(instances))
	}

	return instances[0].IdentityStoreID, nil
}

// resolvePrincipal は、user 名（userName）か group 名（displayName）から ID を引く。無いか、応答に ID が無ければ found が false。
func resolvePrincipal(c *client, store string, group bool, name string) (string, bool, error) {
	op, attr := "get-user-id", "userName"
	if group {
		op, attr = "get-group-id", "displayName"
	}

	id, err := json.Marshal(map[string]any{"UniqueAttribute": map[string]string{"AttributePath": attr, "AttributeValue": name}})
	if err != nil {
		return "", false, err
	}

	var resp struct {
		UserID  string `json:"UserId"`
		GroupID string `json:"GroupId"`
	}

	found, err := c.readOptional("ResourceNotFoundException", &resp, "identitystore", op, "--identity-store-id", store, "--alternate-identifier", string(id))
	if err != nil || !found {
		return "", false, err
	}

	v := resp.UserID
	if group {
		v = resp.GroupID
	}

	if v == "" {
		return "", false, nil
	}

	return v, true, nil
}

// readPrincipals は、parameter を読む。無ければ found が false。users と groups だけを key に持つ、文字列の値の
// object でなければ errParameterUnreadable。
func readPrincipals(c *client, project string) (principalIDs, bool, error) {
	var resp struct {
		Parameter struct {
			Value string `json:"Value"`
		} `json:"Parameter"`
	}

	found, err := c.readOptional("ParameterNotFound", &resp, "ssm", "get-parameter", "--name", principalsParameter(project))
	if err != nil || !found {
		return principalIDs{}, found, err
	}

	var raw map[string]map[string]any
	if err := json.Unmarshal([]byte(resp.Parameter.Value), &raw); err != nil || len(raw) != 2 || raw["users"] == nil || raw["groups"] == nil {
		return principalIDs{}, true, errParameterUnreadable
	}

	p := principalIDs{Users: map[string]string{}, Groups: map[string]string{}}

	for kind, dst := range map[string]map[string]string{"users": p.Users, "groups": p.Groups} {
		for k, v := range raw[kind] {
			s, ok := v.(string)
			if !ok {
				return principalIDs{}, true, errParameterUnreadable
			}

			dst[k] = s
		}
	}

	return p, true, nil
}

// putPrincipals は、3.3 手順6 の手順の実行。入力に無い label は parameter から消える。
func putPrincipals(o options, c *client, t *terminal) error {
	users, err := parsePrincipalSpec(o.users)
	if err != nil {
		return err
	}

	groups, err := parsePrincipalSpec(o.groups)
	if err != nil {
		return err
	}

	if len(users) == 0 {
		return xerrors.Wrap(errPrincipalSpec, "user の label が1つも無い（organization_admin の割当が user を名指す）")
	}

	for label := range users {
		if _, ok := groups[label]; ok {
			return xerrors.Wrap(errPrincipalSpec, "label "+label+" が user と group の両方にあります")
		}
	}

	store, err := identityStoreID(o, c)
	if err != nil {
		return err
	}

	desired := principalIDs{Users: map[string]string{}, Groups: map[string]string{}}

	for _, side := range []struct {
		group bool
		names map[string]string
		dst   map[string]string
	}{{false, users, desired.Users}, {true, groups, desired.Groups}} {
		for _, label := range slices.Sorted(maps.Keys(side.names)) {
			id, found, err := resolvePrincipal(c, store, side.group, side.names[label])
			if err != nil {
				return err
			}

			if !found {
				kind := map[bool]string{false: "user", true: "group"}[side.group]

				return xerrors.Wrap(errPrecondition, kind+" "+side.names[label]+" は "+errPrincipalMissing.Error())
			}

			if !idPattern.MatchString(id) {
				return xerrors.Wrap(errAWSResponse, "identitystore の ID の形が違います: "+id)
			}

			for other, v := range side.dst {
				if v == id {
					return xerrors.Wrap(errPrincipalSpec, "label "+other+" と "+label+" が同じ "+side.names[label]+" を指します")
				}
			}

			side.dst[label] = id
		}
	}

	current, found, err := readPrincipals(c, o.project)
	if err != nil && !xerrors.Is(err, errParameterUnreadable) {
		return err
	}

	if xerrors.Is(err, errParameterUnreadable) {
		fmt.Fprintln(t.out, "⚠️ 今の parameter の値を読めないので、入力だけで置き直します")
	}

	if found && current.equal(desired) {
		fmt.Fprintf(t.out, "✅ %s は既に入力どおりです。書き込みません\n", principalsParameter(o.project))

		return nil
	}

	printPrincipalsDiff(t.out, principalsParameter(o.project), current, desired)

	if n := removed(current.Users, desired.Users) + removed(current.Groups, desired.Groups); n > 0 {
		fmt.Fprintf(t.out, "⚠️ %d 件の label を parameter から消します。割当がその label を名指していれば、次の plan が落ちます\n", n)
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	if err := writePrincipals(c, o.project, desired); err != nil {
		return err
	}

	fmt.Fprintf(t.out, "✅ %s を置き、読み直して一致を確かめました\n", principalsParameter(o.project))

	return nil
}

// writePrincipals は、parameter を p の JSON で置き直し、読み直して一致を確かめる。
func writePrincipals(c *client, project string, p principalIDs) error {
	value, err := json.Marshal(p)
	if err != nil {
		return err
	}

	if err := c.write("ssm", "put-parameter", "--name", principalsParameter(project), "--type", "String", "--overwrite", "--value", string(value)); err != nil {
		return err
	}

	got, found, err := readPrincipals(c, project)
	if err != nil {
		return err
	}

	if !found || !got.equal(p) {
		return xerrors.Wrap(errVerify, principalsParameter(project))
	}

	return nil
}

func printPrincipalsDiff(w io.Writer, name string, current, desired principalIDs) {
	fmt.Fprintf(w, "# %s に書き込む差分\n", name)

	for _, side := range []struct {
		kind      string
		cur, want map[string]string
	}{{"users", current.Users, desired.Users}, {"groups", current.Groups, desired.Groups}} {
		all := maps.Clone(side.cur)
		if all == nil {
			all = map[string]string{}
		}

		maps.Copy(all, side.want)

		for _, k := range slices.Sorted(maps.Keys(all)) {
			cur, inCur := side.cur[k]
			want, inWant := side.want[k]
			label := side.kind + "." + k

			switch {
			case !inCur:
				fmt.Fprintf(w, "  + %s: %s\n", label, want)
			case !inWant:
				fmt.Fprintf(w, "  - %s: %s\n", label, cur)
			case cur != want:
				fmt.Fprintf(w, "  ~ %s: %s → %s\n", label, cur, want)
			default:
				fmt.Fprintf(w, "    %s: %s\n", label, want)
			}
		}
	}
}

// removed は、cur に在って want に無い key の数。
func removed(cur, want map[string]string) int {
	n := 0

	for k := range cur {
		if _, ok := want[k]; !ok {
			n++
		}
	}

	return n
}
