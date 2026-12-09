# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e39f87f5-0abf-488b-864c-63ee1f588140,fd632aaf-b8a1-424d-a4d1-0de22fd3247a,f83121ea-03da-434f-9277-9cd247ab3047,b1a72f66-2236-4f3b-87ba-0da1b366956f
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持ち、この fixture の resource を親に取らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e39f87f5（S3 の通知）: SNS の Topic を持つファイルに aws_s3_bucket_notification が無いことを落とす。この Topic は S3 のイベントの送り先ではなく、S3 の通知は Bucket を持つ usecase が持つ。撤回: KICS がこの query を通知の送り先を持つ Bucket に限ったとき。
# fd632aaf（Network Firewall 無し）: この fixture の VPC は外部への経路を持たない（Route Table は route = []、Internet Gateway と NAT を置かない）。Network Firewall は、外部 egress の経路を持つ構成が置く（ADR-0301 決定16）。撤回: fixture が外部への経路を持つとき。
# f83121ea（VPC の Flow Logs 無し）: この fixture の VPC は1回の run の間だけ在り、ENI を持つ計算資源を置かない。Flow Logs とその宛先は、ユースケースの入力が名指す前提に当たらない（ADR-0102 決定12）。記録は private-aws-access/ADR-0301。撤回: fixture が計算資源か外部への経路を持つとき。
# b1a72f66（SNS の Topic が AWS 管理鍵）: この Topic は alarm の通知先の ARN を与える代役で、購読者を持たず、どの検査も発行を見ない。AWS 管理鍵の Topic へ alarm の通知は届かない見込みで、届くことを fixture は求めない。顧客管理の鍵は、ユースケースの入力が名指す前提に当たらず（ADR-0102 決定12）、検証の role に鍵の作成と Key Policy の権限が要る。撤回: 実環境テストが Topic への通知の配送を見るとき。

# ユースケースの入力が名指す前提と、ユースケースに渡さない予備の subnet と Route Table を持つ。予備は、検証の中身
# （scripts/replica-probe-private-aws-access）が帯域外に endpoint へ足す。ユースケースの入力へ渡すと、足す前から関連付けに入る。
# AZ はリテラルで書く。data source で引くと、検証の role に読み取りが1つ増える。
resource "aws_vpc" "this" {
  #checkov:skip=CKV2_AWS_11:KICS の f83121ea と同じ理由。記録は private-aws-access/ADR-0301 決定2。撤回: fixture が計算資源か外部への経路を持つとき
  #checkov:skip=CKV2_AWS_12:既定の Security Group を管理下に置かない（private-aws-access/ADR-0301 決定1。規則の取り消しは検証の role の tag の条件の外）。撤回: 既定の Security Group が VPC の作成の tag を継ぐと分かったとき
  cidr_block                       = "10.0.0.0/24"
  instance_tenancy                 = "default"
  enable_dns_support               = true
  enable_dns_hostnames             = true
  assign_generated_ipv6_cidr_block = false
}

resource "aws_subnet" "a" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = "10.0.0.0/26"
  availability_zone       = "ap-northeast-1a"
  map_public_ip_on_launch = false
}

resource "aws_subnet" "c" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = "10.0.0.64/26"
  availability_zone       = "ap-northeast-1c"
  map_public_ip_on_launch = false
}

resource "aws_subnet" "spare" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = "10.0.0.128/26"
  availability_zone       = "ap-northeast-1d"
  map_public_ip_on_launch = false
}

# 経路を引数で排他に持つ。gateway 型の endpoint が足す経路は、この引数の差分に出ない。
resource "aws_route_table" "this" {
  vpc_id           = aws_vpc.this.id
  route            = []
  propagating_vgws = []
}

resource "aws_route_table" "spare" {
  vpc_id           = aws_vpc.this.id
  route            = []
  propagating_vgws = []
}

resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.a.id
  route_table_id = aws_route_table.this.id
}

resource "aws_route_table_association" "c" {
  subnet_id      = aws_subnet.c.id
  route_table_id = aws_route_table.this.id
}

# 消費者の役。規則を持たない。ユースケースと同じ apply で作るので、ID は plan の時点で決まらない。
resource "aws_security_group" "consumer_app" {
  #checkov:skip=CKV2_AWS_5:消費者の役は ingress_from の送信元として在り、ENI に付ける主体を fixture は持たない（private-aws-access/ADR-0301 決定3）。撤回: 到達の検証が fixture にクライアントを置く形になったとき
  name        = "${var.project}-sandbox-consumer-app"
  description = "Consumer stand-in that uses every capability."
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "consumer_batch" {
  #checkov:skip=CKV2_AWS_5:消費者の役は ingress_from の送信元として在り、ENI に付ける主体を fixture は持たない（private-aws-access/ADR-0301 決定3）。撤回: 到達の検証が fixture にクライアントを置く形になったとき
  name        = "${var.project}-sandbox-consumer-batch"
  description = "Consumer stand-in that pulls images and writes logs."
  vpc_id      = aws_vpc.this.id
}

resource "aws_sns_topic" "notify" {
  name              = "${var.project}-sandbox-vpce-notify"
  kms_master_key_id = "alias/aws/sns"
}

module "private_aws_access" {
  source = "../../.."

  project          = var.project
  env              = "sandbox"
  vpc_id           = aws_vpc.this.id
  subnet_ids       = [aws_subnet.a.id, aws_subnet.c.id]
  route_table_ids  = [aws_route_table.this.id]
  notify_topic_arn = aws_sns_topic.notify.arn

  ingress_from = {
    app = {
      security_group_id = aws_security_group.consumer_app.id
      uses              = ["image_pull", "log_write", "secret_read"]
    }
    batch = {
      security_group_id = aws_security_group.consumer_batch.id
      uses              = ["image_pull", "log_write"]
    }
  }
}
