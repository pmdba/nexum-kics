resource "aws_eks_cluster" "eks_secret_encryption" {
  name     = "review-eks"
  role_arn = "arn:aws:iam::111122223333:role/eks"
  vpc_config {
    subnet_ids = ["subnet-abc123"]
  }
  encryption_config {
    resources = ["secrets"]
    provider {
      key_arn = "arn:aws:kms:us-east-1:111122223333:key/example"
    }
  }
}

resource "google_container_cluster" "gke_secret_encryption" {
  name               = "review-gke"
  location           = "us-central1"
  initial_node_count = 1
  database_encryption {
    state    = "ENCRYPTED"
    key_name = "projects/example/locations/us/keyRings/ring/cryptoKeys/key"
  }
}

resource "azurerm_kubernetes_cluster" "aks_secret_encryption" {
  name                = "review-aks"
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
    key_vault_key_id = "/subscriptions/example/keyVaults/vault/keys/key"
  }
}
