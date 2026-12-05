# kics-scan disable=0ca1017d-3b80-423e-bb9c-6cd5898d34bd,e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# 0ca1017d（Lambda IAM InvokeFunction）: query は Allow の文を想定しており、この policy の唯一の文（明示の Deny、Action "*"・Resource "*"）を function への許可と読む。この policy は検証の role が作る空の role の全拒否の boundary で、何も許さない（deployment-identity/ADR-0201 決定23）。撤回: KICS がこの query で Effect を見るようになったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たず、tag の書き込みの権限も持たない（deployment-identity/ADR-0201）。撤回: 共通の tag 入力を配線したとき。

# 検証の role が作る複製の role に付ける全拒否の permissions boundary。sandbox にだけ置く（deployment-identity/ADR-0201 決定23）。
resource "aws_iam_policy" "integration_boundary" {
  count = local.integration ? 1 : 0

  name = local.integration_boundary_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "DenyAll", Effect = "Deny", Action = "*", Resource = "*" }]
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}
