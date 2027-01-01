resource "postgresql_schema" "create_policy" {
  name     = "application"
  database = "app"

  policy {
    role   = "developer"
    create = true
  }
}

resource "postgresql_schema" "grant_create_policy" {
  name     = "shared"
  database = "app"

  policy {
    role              = "delegating_admin"
    create_with_grant = true
  }
}

resource "postgresql_schema" "unknown_create_policy" {
  name     = "templated"
  database = "app"

  policy {
    role   = "developer"
    create = var.allow_create
  }
}

resource "postgresql_schema" "null_create_policy" {
  name     = "null_permission"
  database = "app"

  policy {
    role   = "unknown"
    create = null
  }
}

resource "postgresql_schema" "no_create_policy" {
  name     = "reader_schema"
  database = "app"

  policy {
    role   = "reader"
    create = false
  }
}

resource "postgresql_schema" "dynamic_policy" {
  name     = "dynamic_schema"
  database = "app"

  dynamic "policy" {
    for_each = var.policies

    content {
      role   = policy.value.role
      create = policy.value.create
    }
  }
}

resource "postgresql_schema" "multiple_policy_blocks" {
  name     = "multiple"
  database = "app"

  policy {
    role   = "creator"
    create = true
  }

  policy {
    role              = "delegating_creator"
    create_with_grant = true
  }
}
