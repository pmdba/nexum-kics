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
    verify_bundled_query_reference()
    print("Kubernetes STIG isolated Terraform and Ansible fixtures passed (12 queries).")


if __name__ == "__main__":
    main()
