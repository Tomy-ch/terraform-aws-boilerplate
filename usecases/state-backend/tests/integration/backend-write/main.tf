terraform {
  required_version = ">= 1.15.0, < 2.0.0"
}

# resource を持たない apply も、output の値を state として backend へ書く。
output "written_by" {
  description = "書き込みの元の構成。"
  value       = "usecases/state-backend/tests/integration/backend-write"
}
