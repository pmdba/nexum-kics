resource "aws_eks_cluster" "encryption_not_declared" {
  name     = "review-eks-unknown"
  role_arn = "arn:aws:iam::111122223333:role/eks"
}

resource "google_container_cluster" "dynamic_encryption" {
  name               = "review-gke-dynamic"
  location           = "us-central1"
  initial_node_count = 1
  dynamic "database_encryption" {
    for_each = var.encryption
    content {
      state = database_encryption.value.state
    }
  }
}

resource "azurerm_kubernetes_cluster" "unknown_key" {
  name                = "review-aks-unknown"
  location            = "West US"
  resource_group_name = "review-rg"
  dns_prefix          = "review"
  default_node_pool {
    name       = "system"
    node_count = 1
    vm_size    = "Standard_D2s_v3"
  }
  identity {
    type = "SystemAssigned"
  }
  key_management_service {
    key_vault_key_id = var.key_vault_key_id
  }
}

resource "aws_eks_cluster" "null_encryption_resources" {
  name     = "review-eks-null"
  role_arn = "arn:aws:iam::111122223333:role/eks"
  encryption_config {
    resources = null
    provider {
      key_arn = "arn:aws:kms:us-east-1:111122223333:key/example"
    }
  }
}

resource "google_container_cluster" "null_encryption_state" {
  name               = "review-gke-null"
  location           = "us-central1"
  initial_node_count = 1
  database_encryption {
    state    = null
    key_name = "projects/example/locations/us/keyRings/ring/cryptoKeys/key"
  }
}
