resource "kubernetes_deployment" "default_deployment" {
  metadata {
    name = "default-deployment"
    namespace = "default"
  }
  spec {
    selector { match_labels = { app = "deployment" } }
    template {
      metadata { labels = { app = "deployment" } }
      spec {
        container {
          name = "main"
          image = "example.invalid/app:1"
          port {
            container_port = 8080
            host_port      = 443
          }
          env {
            name = "TOKEN"
            value_from {
              secret_key_ref {
                name = "deployment-secret"
                key  = "token"
              }
            }
          }
          env_from {
            secret_ref {
              name = "deployment-env-secret"
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_daemonset" "application_daemonset" {
  metadata {
    name = "application-daemonset"
    namespace = "application"
  }
  spec {
    selector { match_labels = { app = "daemonset" } }
    template {
      metadata { labels = { app = "daemonset" } }
      spec {
        container {
          name = "main"
          image = "example.invalid/app:1"
          port {
            container_port = 8080
            host_port      = 80
          }
          env {
            name = "TOKEN"
            value_from {
              secret_key_ref {
                name = "daemonset-secret"
                key  = "token"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_stateful_set" "application_stateful_set" {
  metadata {
    name = "application-stateful-set"
    namespace = "application"
  }
  spec {
    service_name = "application-stateful-service"
    selector { match_labels = { app = "stateful" } }
    template {
      metadata { labels = { app = "stateful" } }
      spec {
        container {
          name = "main"
          image = "example.invalid/app:1"
          port {
            container_port = 8080
            host_port      = 84
          }
          env {
            name = "TOKEN"
            value_from {
              secret_key_ref {
                name = "stateful-secret"
                key  = "token"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_job" "application_job" {
  metadata {
    name = "application-job"
    namespace = "application"
  }
  spec {
    template {
      metadata { labels = { app = "job" } }
      spec {
        restart_policy = "Never"
        container {
          name = "main"
          image = "example.invalid/app:1"
          port {
            container_port = 8080
            host_port      = 81
          }
          env {
            name = "TOKEN"
            value_from {
              secret_key_ref {
                name = "job-secret"
                key  = "token"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_cron_job" "application_cron_job" {
  metadata {
    name = "application-cron-job"
    namespace = "application"
  }
  spec {
    schedule = "0 * * * *"
    job_template {
      metadata { name = "application-cron-job" }
      spec {
        template {
          metadata { labels = { app = "cron" } }
          spec {
            restart_policy = "Never"
            container {
              name = "main"
              image = "example.invalid/app:1"
              port {
                container_port = 8080
                host_port      = 82
              }
              env {
                name = "TOKEN"
                value_from {
                  secret_key_ref {
                    name = "cron-secret"
                    key  = "token"
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_replication_controller" "default_replication_controller" {
  metadata {
    name = "default-replication-controller"
    namespace = "default"
  }
  spec {
    selector = { app = "replication" }
    template {
      metadata { labels = { app = "replication" } }
      spec {
        container {
          name = "main"
          image = "example.invalid/app:1"
          port {
            container_port = 8080
            host_port      = 83
          }
          env {
            name = "TOKEN"
            value_from {
              secret_key_ref {
                name = "replication-secret"
                key  = "token"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_stateful_set" "system_stateful_set" {
  metadata {
    name = "system-stateful-set"
    namespace = "kube-node-lease"
  }
  spec {
    service_name = "system-stateful-service"
    selector { match_labels = { app = "system-stateful" } }
    template {
      metadata { labels = { app = "system-stateful" } }
      spec {
        container {
          name  = "main"
          image = "example.invalid/app:1"
        }
      }
    }
  }
}

resource "kubernetes_job" "system_public_job" {
  metadata {
    name = "system-public-job"
    namespace = "kube-public"
  }
  spec {
    template {
      metadata { labels = { app = "system-public-job" } }
      spec {
        restart_policy = "Never"
        container {
          name = "main"
          image = "example.invalid/app:1"
        }
      }
    }
  }
}

resource "kubernetes_cron_job" "system_cron_job" {
  metadata {
    name = "system-cron-job"
    namespace = "kube-system"
  }
  spec {
    schedule = "0 * * * *"
    job_template {
      metadata { name = "system-cron-job" }
      spec {
        template {
          metadata { labels = { app = "system-cron" } }
          spec {
            restart_policy = "Never"
            container {
              name = "main"
              image = "example.invalid/app:1"
            }
          }

          resource "kubernetes_pod_v1" "application_pod_v1" {
            metadata {
              name      = "application-pod-v1"
              namespace = "application"
            }
            spec {
              container {
                name  = "main"
                image = "example.invalid/app:1"
                port {
                  container_port = 8080
                  host_port      = 91
                }
                env {
                  name = "TOKEN"
                  value_from {
                    secret_key_ref {
                      name = "pod-v1-secret"
                      key  = "token"
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_deployment_v1" "application_deployment_v1" {
            metadata {
              name      = "application-deployment-v1"
              namespace = "application"
            }
            spec {
              selector { match_labels = { app = "deployment-v1" } }
              template {
                metadata { labels = { app = "deployment-v1" } }
                spec {
                  container {
                    name  = "main"
                    image = "example.invalid/app:1"
                    port {
                      container_port = 8080
                      host_port      = 92
                    }
                    env {
                      name = "TOKEN"
                      value_from {
                        secret_key_ref {
                          name = "deployment-v1-secret"
                          key  = "token"
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_daemon_set_v1" "application_daemon_set_v1" {
            metadata {
              name      = "application-daemon-set-v1"
              namespace = "application"
            }
            spec {
              selector { match_labels = { app = "daemon-set-v1" } }
              template {
                metadata { labels = { app = "daemon-set-v1" } }
                spec {
                  container {
                    name  = "main"
                    image = "example.invalid/app:1"
                    port {
                      container_port = 8080
                      host_port      = 93
                    }
                    env {
                      name = "TOKEN"
                      value_from {
                        secret_key_ref {
                          name = "daemon-set-v1-secret"
                          key  = "token"
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_stateful_set_v1" "application_stateful_set_v1" {
            metadata {
              name      = "application-stateful-set-v1"
              namespace = "application"
            }
            spec {
              service_name = "application-stateful-service-v1"
              selector { match_labels = { app = "stateful-set-v1" } }
              template {
                metadata { labels = { app = "stateful-set-v1" } }
                spec {
                  container {
                    name  = "main"
                    image = "example.invalid/app:1"
                    port {
                      container_port = 8080
                      host_port      = 94
                    }
                    env {
                      name = "TOKEN"
                      value_from {
                        secret_key_ref {
                          name = "stateful-set-v1-secret"
                          key  = "token"
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_job_v1" "application_job_v1" {
            metadata {
              name      = "application-job-v1"
              namespace = "application"
            }
            spec {
              template {
                metadata { labels = { app = "job-v1" } }
                spec {
                  restart_policy = "Never"
                  container {
                    name  = "main"
                    image = "example.invalid/app:1"
                    port {
                      container_port = 8080
                      host_port      = 95
                    }
                    env {
                      name = "TOKEN"
                      value_from {
                        secret_key_ref {
                          name = "job-v1-secret"
                          key  = "token"
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_cron_job_v1" "application_cron_job_v1" {
            metadata {
              name      = "application-cron-job-v1"
              namespace = "application"
            }
            spec {
              schedule = "0 * * * *"
              job_template {
                metadata { name = "application-cron-job-v1" }
                spec {
                  template {
                    metadata { labels = { app = "cron-job-v1" } }
                    spec {
                      restart_policy = "Never"
                      container {
                        name  = "main"
                        image = "example.invalid/app:1"
                        port {
                          container_port = 8080
                          host_port      = 96
                        }
                        env {
                          name = "TOKEN"
                          value_from {
                            secret_key_ref {
                              name = "cron-job-v1-secret"
                              key  = "token"
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          resource "kubernetes_replication_controller_v1" "application_replication_controller_v1" {
            metadata {
              name      = "application-replication-controller-v1"
              namespace = "application"
            }
            spec {
              selector = { app = "replication-controller-v1" }
              template {
                metadata { labels = { app = "replication-controller-v1" } }
                spec {
                  container {
                    name  = "main"
                    image = "example.invalid/app:1"
                    port {
                      container_port = 8080
                      host_port      = 97
                    }
                    env {
                      name = "TOKEN"
                      value_from {
                        secret_key_ref {
                          name = "replication-controller-v1-secret"
                          key  = "token"
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
