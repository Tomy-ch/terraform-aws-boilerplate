mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_vpc_endpoint_service" {
    defaults = { vpc_endpoint_policy_supported = true }
  }
}

variables {
  project          = "tabp"
  env              = "dev"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2"]
  route_table_ids  = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef1", "rtb-0123456789abcdef2"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  ingress_from = {
    app = {
      security_group_id = "sg-0123456789abcdef0"
      uses              = ["image_pull", "log_write", "secret_read"]
    }
  }
}

run "accepts_project_of_42_characters" {
  command = plan

  variables {
    project = join("", [for i in range(42) : "a"])
  }
}

run "rejects_project_of_43_characters" {
  command = plan

  variables {
    project = join("", [for i in range(43) : "a"])
  }

  expect_failures = [var.project]
}

run "rejects_empty_project" {
  command = plan

  variables {
    project = ""
  }

  expect_failures = [var.project]
}

run "rejects_project_with_hyphen" {
  command = plan

  variables {
    project = "ta-bp"
  }

  expect_failures = [var.project]
}

run "rejects_project_with_uppercase" {
  command = plan

  variables {
    project = "Tabp"
  }

  expect_failures = [var.project]
}

run "accepts_env_dev" {
  command = plan

  variables {
    env = "dev"
  }
}

run "accepts_env_stg" {
  command = plan

  variables {
    env = "stg"
  }
}

run "accepts_env_prd" {
  command = plan

  variables {
    env = "prd"
  }
}

run "accepts_env_sandbox" {
  command = plan

  variables {
    env = "sandbox"
  }
}

run "rejects_env_admin" {
  command = plan

  variables {
    env = "admin"
  }

  expect_failures = [var.env]
}

run "rejects_env_security" {
  command = plan

  variables {
    env = "security"
  }

  expect_failures = [var.env]
}

run "rejects_env_log_archive" {
  command = plan

  variables {
    env = "log-archive"
  }

  expect_failures = [var.env]
}

run "rejects_env_empty" {
  command = plan

  variables {
    env = ""
  }

  expect_failures = [var.env]
}

run "rejects_empty_vpc_id" {
  command = plan

  variables {
    vpc_id = ""
  }

  expect_failures = [var.vpc_id]
}

run "rejects_one_subnet" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0"]
  }

  expect_failures = [var.subnet_ids]
}

run "accepts_two_subnets" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
  }
}

run "accepts_four_subnets" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2", "subnet-0123456789abcdef3"]
  }
}

run "rejects_five_subnets" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2", "subnet-0123456789abcdef3", "subnet-0123456789abcdef4"]
  }

  expect_failures = [var.subnet_ids]
}

run "rejects_duplicate_subnets" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef0"]
  }

  expect_failures = [var.subnet_ids]
}

run "rejects_empty_subnet_id" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", ""]
  }

  expect_failures = [var.subnet_ids]
}

run "rejects_no_route_table" {
  command = plan

  variables {
    route_table_ids = []
  }

  expect_failures = [var.route_table_ids]
}

run "accepts_one_route_table" {
  command = plan

  variables {
    route_table_ids = ["rtb-0123456789abcdef0"]
  }
}

run "rejects_duplicate_route_tables" {
  command = plan

  variables {
    route_table_ids = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef0"]
  }

  expect_failures = [var.route_table_ids]
}

run "rejects_empty_route_table_id" {
  command = plan

  variables {
    route_table_ids = [""]
  }

  expect_failures = [var.route_table_ids]
}

run "accepts_no_consumer" {
  command = plan

  variables {
    ingress_from = {}
  }
}

run "accepts_capability_image_pull" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["image_pull"]
      }
    }
  }
}

run "accepts_capability_log_write" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }
}

run "accepts_capability_secret_read" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["secret_read"]
      }
    }
  }
}

run "rejects_capability_outside_the_vocabulary" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write", "session"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_service_name_as_capability" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["ecr.api"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_consumer_without_capability" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = []
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "accepts_consumer_name_of_32_characters" {
  command = plan

  variables {
    ingress_from = {
      abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }
}

run "rejects_consumer_name_of_33_characters" {
  command = plan

  variables {
    ingress_from = {
      abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_consumer_name_starting_with_digit" {
  command = plan

  variables {
    ingress_from = {
      "1app" = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_consumer_name_with_slash" {
  command = plan

  variables {
    ingress_from = {
      "app/web" = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_consumer_name_with_hyphen" {
  command = plan

  variables {
    ingress_from = {
      "app-web" = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_empty_security_group_id" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = ""
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "accepts_two_consumers_with_different_security_groups" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
      batch = {
        security_group_id = "sg-0123456789abcdef1"
        uses              = ["log_write"]
      }
    }
  }
}

run "rejects_two_consumers_sharing_a_security_group" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
      batch = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["image_pull"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_topic_arn_of_another_service" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sqs:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_topic_arn_with_11_digit_account" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:12345678901:tabp-dev-ops-notification"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_fifo_topic" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification.fifo"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_topic_arn_without_name" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_subscription_arn" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification:8a21d249-4329-4871-acc6-7be709c6ea7f"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_blank_vpc_id" {
  command = plan

  variables {
    vpc_id = "  "
  }

  expect_failures = [var.vpc_id]
}

run "rejects_null_subnet_id" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", null]
  }

  expect_failures = [var.subnet_ids]
}

run "rejects_blank_subnet_id" {
  command = plan

  variables {
    subnet_ids = ["subnet-0123456789abcdef0", " "]
  }

  expect_failures = [var.subnet_ids]
}

run "rejects_null_route_table_id" {
  command = plan

  variables {
    route_table_ids = [null]
  }

  expect_failures = [var.route_table_ids]
}

run "rejects_blank_route_table_id" {
  command = plan

  variables {
    route_table_ids = [" "]
  }

  expect_failures = [var.route_table_ids]
}

run "rejects_null_security_group_id" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = null
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_blank_security_group_id" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = " "
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_null_uses" {
  command = plan

  variables {
    ingress_from = {
      app = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = null
      }
    }
  }

  expect_failures = [var.ingress_from]
}

run "rejects_consumer_name_with_uppercase" {
  command = plan

  variables {
    ingress_from = {
      App = {
        security_group_id = "sg-0123456789abcdef0"
        uses              = ["log_write"]
      }
    }
  }

  expect_failures = [var.ingress_from]
}
