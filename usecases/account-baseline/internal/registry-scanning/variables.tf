variable "regions" {
  description = "registry のスキャンの設定を置くリージョンの集合（使うリージョン）。"
  type        = set(string)
  nullable    = false

  validation {
    condition     = length(var.regions) > 0
    error_message = "regions は空にできません。"
  }
}
