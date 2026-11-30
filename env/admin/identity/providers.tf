provider "aws" {
  region = "ap-northeast-1"
}

# 管理から外す（removed の forget）にも、state に記録した元の provider の設定が要る。forget はメンバーの API を
# 呼ばないので、メンバーの role を引き受けない。どの resource も使わないので TFLint の未使用の検出を抑止する。
# 後片付け（docs/setup/member-bootstrap.md の 3.4 の3）で removed と一緒に provider と抑止を消す。
# tflint-ignore: terraform_unused_declarations
provider "aws" {
  alias  = "security"
  region = "ap-northeast-1"
}

# tflint-ignore: terraform_unused_declarations
provider "aws" {
  alias  = "log_archive"
  region = "ap-northeast-1"
}
