#!/usr/bin/env python3
"""Verify Kubernetes STIG review queries with the pinned KICS parser."""

import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (
    "checkmarx/kics@sha256:"
    "8ddc9955bfb219bd23f9400f745d9c4e55e611375a8fa115953b7796e020f816"
)

EXPECTED = {
    "Terraform": {
        "6a274882-2b9c-4810-8d70-274882000001": [
            ("positive.tf", 8, "aws_eks_cluster[eks_secret_encryption].encryption_config.resources", "EKS encryption_config declares resources including secrets. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("positive.tf", 20, "google_container_cluster[gke_secret_encryption].database_encryption.state", "GKE database_encryption state is declared as ENCRYPTED. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("positive.tf", 39, "azurerm_kubernetes_cluster[aks_secret_encryption].key_management_service.key_vault_key_id", "AKS key_management_service declares a Key Vault key identifier. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("unknown.tf", 1, "aws_eks_cluster[encryption_not_declared].encryption_config", "encryption_config is not declared; defaults and effective encryption are unknown. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("unknown.tf", 10, "google_container_cluster[dynamic_encryption].dynamic.database_encryption", "dynamic database_encryption is declared; evaluated state is unknown. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("unknown.tf", 32, "azurerm_kubernetes_cluster[unknown_key].key_management_service.key_vault_key_id", "AKS key_management_service key identifier is unknown. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("unknown.tf", 40, "aws_eks_cluster[null_encryption_resources].encryption_config.resources", "EKS encryption_config resources are unknown. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
            ("unknown.tf", 52, "google_container_cluster[null_encryption_state].database_encryption.state", "GKE database_encryption state is unknown. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption."),
        ],
        "6a292383-2b9c-4810-8d70-242383000001": [
            ("positive.tf", 5, "kubernetes_manifest[default_pod].manifest.metadata.namespace", "kind=Pod; namespace=default. User ownership and live cluster contents are not established."),
            ("positive.tf", 12, "kubernetes_pod[kube_public].metadata.namespace", "kind=Pod; namespace=kube-public. User ownership and live cluster contents are not established."),
            ("unknown.tf", 9, "kubernetes_manifest[missing_namespace].manifest.metadata.namespace", "kind=ConfigMap; namespace=unknown. User ownership and live cluster contents are not established."),
            ("unknown.tf", 13, "kubernetes_manifest[null_namespace].manifest.metadata.namespace", "kind=Secret; namespace=unknown. User ownership and live cluster contents are not established."),
        ],
        "6a292414-2b9c-4810-8d70-242414000001": [
            ("dynamic.tf", 10, "kubernetes_pod[dynamic_port].spec.container.dynamic.port", "hostPort=unknown (dynamic port block); namespace=default. User-Pod scope and runtime binding are not established."),
            ("null.tf", 6, "kubernetes_manifest[null_host_port].manifest.containers[0].ports[0].hostPort", "hostPort=unknown; namespace=default. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established."),
            ("positive.tf", 6, "kubernetes_manifest[low_host_port].manifest.containers[0].ports[0].hostPort", "hostPort=443 (below 1024); namespace=default. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established."),
            ("positive.tf", 21, "kubernetes_pod[typed_low_port].spec.container.port.host_port", "hostPort=80 (below 1024); namespace=default. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established."),
            ("unknown.tf", 6, "kubernetes_manifest[unknown_port].manifest.containers[0].ports[0].hostPort", "hostPort=unknown; namespace=default. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established."),
        ],
        "6a292417-2b9c-4810-8d70-242417000001": [
            ("positive.tf", 5, "kubernetes_manifest[system_pod].manifest.metadata.namespace", "kind=Pod; namespace=kube-system. The declaration does not establish user-vs-management functionality or live Pod state."),
            ("positive.tf", 12, "kubernetes_pod[public_pod].metadata.namespace", "kind=Pod; namespace=kube-public. The declaration does not establish user-vs-management functionality or live Pod state."),
        ],
        "6a292415-2b9c-4810-8d70-242415000001": [
            ("positive.tf", 2, "kubernetes_manifest[secret_environment].manifest.containers[0].env[0].valueFrom.secretKeyRef", "A Secret key reference is declared in a container environment variable; secret name/key=app-secret. Runtime environment, approval, and compliance are not established."),
            ("positive.tf", 29, "kubernetes_pod[typed_secret_environment].spec.container.env.value_from.secret_key_ref", "A Secret key reference is declared in a container environment variable; secret name/key=app-secret. Runtime environment, approval, and compliance are not established."),
            ("positive.tf", 2, "kubernetes_manifest[secret_environment].manifest.containers[0].envFrom[0].secretRef", "A Secret reference is declared through envFrom; secret name=shared-secret. Runtime environment, approval, and compliance are not established."),
            ("unknown.tf", 2, "kubernetes_manifest[templated_secret_environment].manifest.containers[0].env[0].valueFrom.secretKeyRef", "A Secret key reference is declared in a container environment variable; secret name/key=unknown. Runtime environment, approval, and compliance are not established."),
            ("unknown.tf", 25, "kubernetes_pod[dynamic_environment].spec.container.dynamic.env", "Container env values are dynamic and Secret references are unknown; this INFO signal is review-only."),
        ],
        "6a292437-2b9c-4810-8d70-242437000001": [
            ("positive.tf", 6, "kubernetes_manifest[legacy_policy].manifest.spec", 'PodSecurityPolicy apiVersion=policy/v1beta1; runAsUser={"rule": "MustRunAsNonRoot"}; supplementalGroups={"ranges": [{"max": 100, "min": 1}], "rule": "MustRunAs"}; fsGroup={"rule": "MustRunAs"}. This INFO observation does not establish API availability, admission enforcement, or compliance.'),
            ("unknown.tf", 6, "kubernetes_manifest[incomplete_policy].manifest.spec", "PodSecurityPolicy apiVersion=policy/v1beta1; runAsUser=unknown (expression or dynamic value); supplementalGroups=unknown (null or non-object); fsGroup=unknown (missing). This INFO observation does not establish API availability, admission enforcement, or compliance."),
        ],
        "6a274884-2b9c-4810-8d70-274884000001": [
            ("positive.tf", 6, "kubernetes_role[secret_reader].rule", "Secret read rule status=declared Secret read verb. Bindings, effective access, and organizational justification are not evaluated."),
            ("positive.tf", 14, "kubernetes_manifest[wildcard_reader].manifest.rules[0]", "kind=ClusterRole; Secret read rule status=declared Secret read verb. Bindings, effective access, and organizational justification are not evaluated."),
            ("unknown.tf", 6, "kubernetes_manifest[unknown_reader].manifest.rules", "kind=Role; rules are unknown because the declared value is not a statically visible object or array. Bindings and effective authorization are not evaluated."),
            ("unknown.tf", 11, "kubernetes_manifest[null_verbs].manifest.rules[0]", "kind=Role; Secret read rule status=unknown (verb set). Bindings, effective access, and organizational justification are not evaluated."),
            ("unknown.tf", 23, "kubernetes_cluster_role[dynamic_rules].dynamic.rule", "Role rule values are dynamic and unknown; bindings and effective authorization are not evaluated."),
        ],
    },
    "Ansible": {
        "6a292383-2b9c-4810-8d70-242383000002": [
            ("positive.yaml", 11, "kubernetes.core.k8s.definition.metadata.namespace", "kind=Pod; namespace=default; task state=default present. User ownership, task execution, and live cluster contents are not established."),
            ("positive.yaml", 19, "k8s.resource_definition.metadata.namespace", "kind=Pod; namespace=kube-public; task state=default present. User ownership, task execution, and live cluster contents are not established."),
            ("unknown.yaml", 26, "kubernetes.core.k8s.definition.metadata.namespace", "kind=ConfigMap; namespace=unknown; task state=default present. User ownership, task execution, and live cluster contents are not established."),
            ("unknown.yaml", 26, "kubernetes.core.k8s.definition.metadata.namespace", "kind=Secret; namespace=unknown; task state=default present. User ownership, task execution, and live cluster contents are not established."),
            ("unknown.yaml", 13, "k8s.namespace", "kind=Service; namespace=kube-node-lease; task state=default present. User ownership, task execution, and live cluster contents are not established."),
        ],
        "6a292414-2b9c-4810-8d70-242414000002": [
            ("positive.yaml", 6, "kubernetes.core.k8s.definition.containers[0].ports[0].hostPort", "kind=Pod; hostPort=443 (below 1024); namespace=default; task state=default present. The source defines privileged ports as below 1024; user-Pod scope, task execution, and runtime binding are not established."),
            ("unknown.yaml", 22, "kubernetes.core.k8s.definition.containers[0].ports[0].hostPort", "kind=Pod; hostPort=unknown; namespace=application; task state=default present. The source defines privileged ports as below 1024; user-Pod scope, task execution, and runtime binding are not established."),
        ],
        "6a292417-2b9c-4810-8d70-242417000002": [
            ("positive.yaml", 11, "kubernetes.core.k8s.definition.metadata.namespace", "kind=Pod; namespace=kube-system; task state=default present. The declaration does not establish user-vs-management functionality, task execution, or live Pod state."),
        ],
        "6a292437-2b9c-4810-8d70-242437000002": [
            ("positive.yaml", 11, "kubernetes.core.k8s.definition.spec", 'PodSecurityPolicy apiVersion=policy/v1beta1; runAsUser={"rule": "MustRunAsNonRoot"}; supplementalGroups={"ranges": [{"max": 100, "min": 1}], "rule": "MustRunAs"}; fsGroup={"rule": "MustRunAs"}; task state=default present. This INFO observation does not establish API availability, task execution, admission enforcement, or compliance.'),
            ("unknown.yaml", 11, "k8s.resource_definition.spec", "PodSecurityPolicy apiVersion=policy/v1beta1; runAsUser=unknown (expression or dynamic value); supplementalGroups=unknown (null or non-object); fsGroup=unknown (missing); task state=default present. This INFO observation does not establish API availability, task execution, admission enforcement, or compliance."),
        ],
        "6a292415-2b9c-4810-8d70-242415000002": [
            ("positive.yaml", 18, "kubernetes.core.k8s.definition.containers[0].env[0].valueFrom.secretKeyRef", "A Secret key reference is declared in a container environment variable; secret name/key=app-secret; task state=default present. Runtime environment, approval, and task execution are not established."),
            ("positive.yaml", 22, "kubernetes.core.k8s.definition.containers[0].envFrom[0].secretRef", "A Secret reference is declared through envFrom; secret name=shared-secret; task state=default present. Runtime environment, approval, and task execution are not established."),
            ("unknown.yaml", 18, "kubernetes.core.k8s.definition.containers[0].env[0].valueFrom.secretKeyRef", "A Secret key reference is declared in a container environment variable; secret name/key=unknown; task state=default present. Runtime environment, approval, and task execution are not established."),
            ("unknown.yaml", 32, "k8s.definition.containers[0].env", "Container env is explicitly declared but is not a statically visible array; Secret references are unknown; task state=default present. This INFO signal is review-only."),
            ("unknown.yaml", 23, "kubernetes.core.k8s.definition.containers[0].env[0].valueFrom", "valueFrom is explicitly declared but is not a statically visible object; the reference type and Secret identity are unknown; task state=default present."),
        ],
        "6a274884-2b9c-4810-8d70-274884000002": [
            ("positive.yaml", 13, "kubernetes.core.k8s.definition.rules[0]", "kind=Role; Secret read rule status=declared Secret read verb; task state=default present. Bindings, effective access, organizational justification, and task execution are not evaluated."),
            ("positive.yaml", 24, "k8s.resource_definition.rules[0]", "kind=ClusterRole; Secret read rule status=declared Secret read verb; task state=default present. Bindings, effective access, organizational justification, and task execution are not evaluated."),
            ("unknown.yaml", 11, "kubernetes.core.k8s.definition.rules", "kind=Role; rules are unknown because the declared value is not a statically visible object or array; task state=default present. Bindings and effective authorization are not evaluated."),
            ("unknown.yaml", 20, "kubernetes.core.k8s.definition.rules[0]", "kind=Role; Secret read rule status=unknown (verb set); task state=default present. Bindings, effective access, organizational justification, and task execution are not evaluated."),
        ],
        "6a292453-2b9c-4810-8d70-242453000002": [
            ("positive.yaml", 2, "V-242453 /etc/kubernetes/kubelet.conf owner/group review", "path=/etc/kubernetes/kubelet.conf; declared owner=declared root; declared group=declared root. Host applicability, resulting file metadata, task execution, and compliance are not established."),
            ("positive.yaml", 8, "V-242457 /var/lib/kubelet/config.yaml owner/group review", "path=/var/lib/kubelet/config.yaml; declared owner=unknown; declared group=declared root. Host applicability, resulting file metadata, task execution, and compliance are not established."),
            ("unknown.yaml", 2, "V-242453 /etc/kubernetes/kubelet.conf owner/group review", "path=/etc/kubernetes/kubelet.conf; declared owner=unknown; declared group=not declared; effective value unknown. Host applicability, resulting file metadata, task execution, and compliance are not established."),
            ("unknown.yaml", 7, "V-242457 /var/lib/kubelet/config.yaml owner/group review", "path=/var/lib/kubelet/config.yaml; declared owner=not declared; effective value unknown; declared group=not declared; effective value unknown. Host applicability, resulting file metadata, task execution, and compliance are not established."),
        ],
        "6a292452-2b9c-4810-8d70-242452000002": [
            ("positive.yaml", 2, "V-242452 /etc/kubernetes/kubelet.conf mode review", "path=/etc/kubernetes/kubelet.conf; declared mode=declared 0644. Missing mode, module defaults, resulting permissions, host applicability, task execution, and compliance are not inferred."),
            ("positive.yaml", 7, "V-242456 /var/lib/kubelet/config.yaml mode review", "path=/var/lib/kubelet/config.yaml; declared mode=unknown. Missing mode, module defaults, resulting permissions, host applicability, task execution, and compliance are not inferred."),
            ("unknown.yaml", 2, "V-242452 /etc/kubernetes/kubelet.conf mode review", "path=/etc/kubernetes/kubelet.conf; declared mode=unknown. Missing mode, module defaults, resulting permissions, host applicability, task execution, and compliance are not inferred."),
            ("unknown.yaml", 7, "V-242456 /var/lib/kubelet/config.yaml mode review", "path=/var/lib/kubelet/config.yaml; declared mode=not declared; effective mode unknown. Missing mode, module defaults, resulting permissions, host applicability, task execution, and compliance are not inferred."),
        ],
    },
}


def scan(platform, query_dir):
    with tempfile.TemporaryDirectory(prefix="kics-kubernetes-stig-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-e", "DISABLE_CRASH_REPORT=0",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", f"/queries/{platform.lower()}/kubernetes/{query_dir}/test",
            "-q", f"/queries/{platform.lower()}/kubernetes/{query_dir}",
            "-t", platform,
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = Path(output) / "results.json"
        if not report_path.is_file():
            raise RuntimeError(
                f"KICS produced no {platform} report ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        report = json.loads(report_path.read_text())
        if completed.returncode:
            raise RuntimeError(
                f"KICS {platform} scan failed ({completed.returncode}):\n"
                f"{completed.stdout}\n{completed.stderr}"
            )
        return report


def scan_workload_fixture(platform, query_dir, fixture_name):
    with tempfile.TemporaryDirectory(prefix="kics-kubernetes-workloads-") as output:
        fixture_path = ROOT / "tests" / "fixtures" / "kubernetes-stig-workloads" / fixture_name
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{fixture_path}:/fixture/{fixture_name}:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/fixture",
            "-q", f"/queries/{platform.lower()}/kubernetes/{query_dir}",
            "-t", platform,
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = Path(output) / "results.json"
        assert report_path.is_file(), (completed.stdout, completed.stderr)
        report = json.loads(report_path.read_text())
        assert completed.returncode == 0, (completed.stdout, completed.stderr)
        assert report["kics_version"] == "v2.2.3", report["kics_version"]
        assert report["queries_total"] == 1, report
        assert report["queries_failed_to_execute"] == 0, report
        assert report["files_failed_to_scan"] == 0, report
        assert report["files_parsed"] == 1, report
        return report["queries"][0]


def verify_typed_workloads():
    terraform_results = {
        "kubernetes_deployment[default_deployment].spec.template.spec.container.port.host_port": (
            16, "443", "default",
        ),
        "kubernetes_daemonset[application_daemonset].spec.template.spec.container.port.host_port": (
            53, "80", "application",
        ),
        "kubernetes_stateful_set[application_stateful_set].spec.template.spec.container.port.host_port": (
            86, "84", "application",
        ),
        "kubernetes_job[application_job].spec.template.spec.container.port.host_port": (
            118, "81", "application",
        ),
        "kubernetes_cron_job[application_cron_job].spec.job_template.spec.template.spec.container.port.host_port": (
            154, "82", "application",
        ),
        "kubernetes_replication_controller[default_replication_controller].spec.template.spec.container.port.host_port": (
            188, "83", "default",
        ),
    }
    query = scan_workload_fixture(
        "Terraform", "stig_host_privileged_port_review", "terraform.tf"
    )
    assert query["query_id"] == "6a292414-2b9c-4810-8d70-242414000001"
    expected_host_message = (
        "The source defines privileged ports as below 1024; user-Pod scope "
        "and runtime binding are not established."
    )
    assert {
        (item["line"], item["search_key"], item["actual_value"])
        for item in query["files"]
    } == {
        (
            line,
            key,
            f"hostPort={port} (below 1024); namespace={namespace}. {expected_host_message}",
        )
        for key, (line, port, namespace) in terraform_results.items()
    }
    terraform_secret_query = scan_workload_fixture(
        "Terraform", "stig_secret_environment_review", "terraform.tf"
    )
    assert terraform_secret_query["query_id"] == "6a292415-2b9c-4810-8d70-242415000001"
    assert {
        item["search_key"].split("[", 1)[0]
        for item in terraform_secret_query["files"]
    } == {
        "kubernetes_deployment",
        "kubernetes_daemonset",
        "kubernetes_stateful_set",
        "kubernetes_job",
        "kubernetes_cron_job",
        "kubernetes_replication_controller",
    }
    terraform_system_query = scan_workload_fixture(
        "Terraform", "stig_system_namespace_pod_review", "terraform.tf"
    )
    assert terraform_system_query["query_id"] == "6a292417-2b9c-4810-8d70-242417000001"
    assert {
        (item["line"], item["search_key"], item["actual_value"])
        for item in terraform_system_query["files"]
    } == {
        (208, "kubernetes_stateful_set[system_stateful_set].metadata.namespace",
         "kind=StatefulSet; namespace=kube-node-lease. The template does not establish a running Pod or user-vs-management functionality."),
        (228, "kubernetes_job[system_public_job].metadata.namespace",
         "kind=Job; namespace=kube-public. The template does not establish a running Pod or user-vs-management functionality."),
        (247, "kubernetes_cron_job[system_cron_job].metadata.namespace",
         "kind=CronJob; namespace=kube-system. The template does not establish a running Pod or user-vs-management functionality."),
    }
    terraform_user_query = scan_workload_fixture(
        "Terraform", "stig_user_namespace_review", "terraform.tf"
    )
    assert terraform_user_query["query_id"] == "6a292383-2b9c-4810-8d70-242383000001"
    assert {
        (item["line"], item["search_key"], item["actual_value"])
        for item in terraform_user_query["files"]
    } == {
        (4, "kubernetes_deployment[default_deployment].metadata.namespace",
         "kind=Deployment; namespace=default. User ownership and live cluster contents are not established."),
        (176, "kubernetes_replication_controller[default_replication_controller].metadata.namespace",
         "kind=ReplicationController; namespace=default. User ownership and live cluster contents are not established."),
        (208, "kubernetes_stateful_set[system_stateful_set].metadata.namespace",
         "kind=StatefulSet; namespace=kube-node-lease. User ownership and live cluster contents are not established."),
        (228, "kubernetes_job[system_public_job].metadata.namespace",
         "kind=Job; namespace=kube-public. User ownership and live cluster contents are not established."),
    }
    ansible_query = scan_workload_fixture(
        "Ansible", "stig_host_privileged_port_review", "ansible.yaml"
    )
    assert ansible_query["query_id"] == "6a292414-2b9c-4810-8d70-242414000002"
    assert {
        item["actual_value"].split(";")[0].replace("kind=", "", 1)
        for item in ansible_query["files"]
    } == {
        "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob",
        "ReplicationController",
    }
    assert all(item["line"] == 64 for item in ansible_query["files"]), (
        "KICS Ansible task-level attribution is the task line, not nested property line"
    )
    ansible_secret_query = scan_workload_fixture(
        "Ansible", "stig_secret_environment_review", "ansible.yaml"
    )
    assert ansible_secret_query["query_id"] == "6a292415-2b9c-4810-8d70-242415000002"
    assert {
        name
        for name in (
            "deployment-secret",
            "cron-secret",
            "daemonset-secret",
            "statefulset-secret",
            "job-secret",
            "replication-secret",
            "application-cron-secret",
        )
        if any(name in item["actual_value"] for item in ansible_secret_query["files"])
    } == {
        "deployment-secret",
        "cron-secret",
        "daemonset-secret",
        "statefulset-secret",
        "job-secret",
        "replication-secret",
        "application-cron-secret",
    }


def verify_bundled_query_reference():
    with tempfile.TemporaryDirectory(prefix="kics-kubernetes-builtin-") as output:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'queries'}:/queries:ro",
            "-v", f"{output}:/output",
            IMAGE, "scan",
            "-p", "/queries/terraform/kubernetes/stig_secret_environment_review/test",
            "-q", "/app/bin/assets/queries/terraform/kubernetes/secrets_as_environment_variables",
            "-t", "Terraform",
            "-o", "/output",
            "--report-formats", "json",
            "--disable-secrets",
            "--ignore-on-exit", "results",
            "--no-progress",
            "--ci",
        ]
        completed = subprocess.run(command, capture_output=True, text=True)
        report_path = Path(output) / "results.json"
        assert report_path.is_file(), (completed.stdout, completed.stderr)
        report = json.loads(report_path.read_text())
        assert completed.returncode == 0, (completed.stdout, completed.stderr)
        assert report["kics_version"] == "v2.2.3", report["kics_version"]
        assert report["queries_total"] == 1, report
        assert report["queries_failed_to_execute"] == 0, report
        assert report["files_failed_to_scan"] == 0, report
        assert report["files_parsed"] == 3, report
        assert report["total_counter"] == 2, report
        query = report["queries"][0]
        assert query["query_id"] == "6d8f1a10-b6cd-48f0-b960-f7c535d5cdb8"
        assert query["severity"] == "LOW"
        actual = sorted(
            (Path(item["file_name"]).name, item["line"], item["search_key"])
            for item in query["files"]
        )
        assert actual == [
            ("positive.tf", 23, "kubernetes_pod[typed_secret_environment].spec.container.env_from"),
            ("positive.tf", 26, "kubernetes_pod[typed_secret_environment].spec.container.env"),
        ], actual


def verify_bundled_metadata_collisions(metadata_ids):
    command = [
        "docker", "run", "--rm", "-i", "--entrypoint", "/bin/sh", IMAGE,
        "-c", "grep -R -n -F -f - /app/bin/assets/queries",
    ]
    completed = subprocess.run(
        command,
        input="".join(f"{value}\n" for value in metadata_ids),
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1 and not completed.stdout, (
        completed.returncode, completed.stdout, completed.stderr
    )


def main():
    metadata_ids = []
    description_ids = []
    for metadata_path in (ROOT / "queries").rglob("metadata.json"):
        metadata = json.loads(metadata_path.read_text())
        metadata_ids.append(metadata["id"])
        description_ids.append(metadata["descriptionID"])
    assert len(metadata_ids) == len(set(metadata_ids)), "duplicate custom query IDs"
    assert len(description_ids) == len(set(description_ids)), "duplicate custom description IDs"
    verify_bundled_metadata_collisions(metadata_ids + description_ids)

    for platform, expected_queries in EXPECTED.items():
        query_root = ROOT / "queries" / platform.lower() / "kubernetes"
        for query_id, expected in expected_queries.items():
            metadata = next(
                json.loads(path.read_text())
                for path in query_root.glob("*/metadata.json")
                if json.loads(path.read_text())["id"] == query_id
            )
            query_path = next(
                path.parent for path in query_root.glob("*/metadata.json")
                if json.loads(path.read_text())["id"] == query_id
            )
            report = scan(platform, query_path.name)
            assert report["kics_version"] == "v2.2.3", report["kics_version"]
            assert report["queries_total"] == 1, report
            assert report["queries_failed_to_execute"] == 0, report
            assert report["files_failed_to_scan"] == 0, report
            fixture_files = [
                path for path in (query_path / "test").iterdir()
                if path.suffix in {".tf", ".yaml", ".yml"}
            ]
            assert report["files_parsed"] == len(fixture_files), report
            assert len(report["queries"]) == 1, report["queries"]
            query = report["queries"][0]
            assert query["query_id"] == query_id, query
            assert query["severity"] == "INFO", query
            actual = sorted(
                (Path(item["file_name"]).name, item["line"], item["search_key"], item["actual_value"])
                for item in query["files"]
            )
            assert actual == sorted(expected), (query_path.name, actual, expected)

            expected_results = json.loads(
                (query_path / "test" / "positive_expected_result.json").read_text()
            )
            assert sorted((item["fileName"], item["line"]) for item in expected_results) == sorted(
                (filename, line) for filename, line, _, _ in expected
            )
            assert all(
                item["queryName"] == metadata["queryName"]
                and item["severity"] == "INFO"
                for item in expected_results
            ), expected_results
    verify_typed_workloads()
    verify_bundled_query_reference()
    print("Kubernetes STIG isolated Terraform and Ansible fixtures passed (15 queries plus shared typed workloads).")


if __name__ == "__main__":
    main()
