package main

import (
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// keyKind は、鍵の種類の公開の語。鍵は、usecase と run の tag と、期待残存の状態と予定日で照らす。
const keyKind = "kms-key"

// declaration は、1つのユースケースの複製の期待残存の宣言（ADR-0401 決定16 の識別子・状態・期限）。
type declaration = replica.Declaration

var errDeclaration = replica.ErrDeclaration

// readDeclaration は、path の宣言を読みます。知らない欄、2つ目の値、欠けた欄と範囲の外の値を errDeclaration にする。
func readDeclaration(readFile func(string) ([]byte, error), path string) (declaration, error) {
	return replica.ReadDeclaration(readFile, path)
}

// declaredKinds は、宣言した種類の公開の語を、種類の表の順（公開の行に並べる順）で返します。
func declaredKinds(d declaration) []string {
	var names []string

	for _, k := range replica.Kinds() {
		if _, ok := d.Kinds[k.Name]; ok {
			names = append(names, k.Name)
		}
	}

	return names
}

// namedKinds は、宣言した種類のうち名前で見分けるものを、列挙する順（Bucket・alias・role）で返します。
func namedKinds(d declaration) []replica.Kind {
	var named []replica.Kind

	for _, name := range []string{"s3-bucket", "kms-alias", "iam-role"} {
		if _, ok := d.Kinds[name]; ok {
			k, _ := replica.LookupKind(name)
			named = append(named, k)
		}
	}

	return named
}

// keyResidue は、鍵の期待残存（destroy の後に残ってよい状態と、削除の予定日の窓）を返します。鍵を宣言しない usecase は零値。
func keyResidue(d declaration) replica.Residue {
	r, _ := d.ResidueOf(keyKind)

	return r
}

// keyTags は、照合が鍵の所有の根拠にする tag の key と値の形。掃除の driver は作業ファイルからこれを読み、鍵の削除の予約の
// 直前に鍵の tag を照らす。run の値の形は declaration.RunPattern と同じ。
func keyTags(d declaration) leftover.Tags {
	return leftover.Tags{
		RunKey: replica.RunTagKey, RunPrefix: d.NamePrefix, RunMaxLength: d.ProjectMaxLength,
		UsecaseKey: replica.UsecaseTagKey, Usecase: d.Usecase,
	}
}
