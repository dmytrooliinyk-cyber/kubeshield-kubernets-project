import argparse
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml


SEVERITY = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1
}


def audit_document(document):

    findings = []

    if not isinstance(document, dict):
        return findings

    kind = document.get("kind", "")
    metadata = document.get("metadata", {})
    name = metadata.get("name", "unknown")

    resource = f"{kind}/{name}"

    def add(rule, severity, message, recommendation):

        findings.append({
            "rule": rule,
            "severity": severity,
            "resource": resource,
            "message": message,
            "recommendation": recommendation
        })

    if kind in ["Role", "ClusterRole"]:

        for index, rule in enumerate(
            document.get("rules", [])
        ):

            verbs = set(rule.get("verbs", []))
            resources = set(rule.get("resources", []))
            groups = set(rule.get("apiGroups", []))

            prefix = f"Rule {index + 1}: "

            if "*" in verbs:

                add(
                    "RB001",
                    "critical",
                    prefix + "Wildcard verbs detected",
                    "Specify only required verbs"
                )

            if "*" in resources:

                add(
                    "RB002",
                    "critical",
                    prefix + "Wildcard resources detected",
                    "Specify individual required resources"
                )

            if "*" in groups:

                add(
                    "RB003",
                    "high",
                    prefix + "Wildcard API groups detected",
                    "Restrict API groups"
                )

            secret_access = (
                "secrets" in resources
                or "*" in resources
            )

            secret_read = bool(
                verbs.intersection(
                    {"get", "list", "watch", "*"}
                )
            )

            if secret_access and secret_read and (
                "" in groups or "*" in groups
            ):

                add(
                    "RB004",
                    "high",
                    prefix + "Secret read access detected",
                    "Remove unnecessary access to Secrets"
                )

            if verbs.intersection(
                {"bind", "escalate", "impersonate", "*"}
            ):

                add(
                    "RB005",
                    "critical",
                    prefix + "Sensitive privilege-management verbs",
                    "Restrict bind, escalate and impersonate"
                )

            if (
                resources.intersection(
                    {"pods/exec", "pods/attach", "*"}
                )
                and verbs.intersection({"create", "get", "*"})
                and ("" in groups or "*" in groups)
            ):

                add(
                    "RB006",
                    "high",
                    prefix + "Container execution access",
                    "Restrict interactive container access"
                )

            workload_resources = {
                "pods",
                "deployments",
                "daemonsets",
                "statefulsets",
                "jobs",
                "cronjobs",
                "*"
            }

            write_verbs = {
                "create",
                "update",
                "patch",
                "*"
            }

            if (
                resources.intersection(workload_resources)
                and verbs.intersection(write_verbs)
            ):

                add(
                    "RB007",
                    "high",
                    prefix + "Workload modification permissions",
                    "Grant workload write access only when needed"
                )

            if "deletecollection" in verbs:

                add(
                    "RB008",
                    "high",
                    prefix + "Bulk resource deletion allowed",
                    "Restrict deletecollection permission"
                )

    if kind in ["RoleBinding", "ClusterRoleBinding"]:

        role = document.get("roleRef", {})

        if (
            role.get("kind") == "ClusterRole"
            and role.get("name") == "cluster-admin"
        ):

            add(
                "RB009",
                "critical",
                "Binding references cluster-admin",
                "Use a dedicated least-privilege role"
            )

        for subject in document.get("subjects", []):

            subject_name = subject.get("name", "")
            subject_kind = subject.get("kind", "")

            if (
                subject_kind == "Group"
                and subject_name in [
                    "system:authenticated",
                    "system:unauthenticated",
                    "system:serviceaccounts"
                ]
            ):

                add(
                    "RB010",
                    "high",
                    f"Broad identity group: {subject_name}",
                    "Bind permissions to specific identities"
                )

            if (
                subject_kind == "ServiceAccount"
                and subject_name == "default"
            ):

                add(
                    "RB011",
                    "medium",
                    "Permissions granted to default ServiceAccount",
                    "Create a dedicated ServiceAccount"
                )

        if kind == "ClusterRoleBinding":

            add(
                "RB012",
                "medium",
                "Cluster-wide role binding detected",
                "Verify that cluster-wide access is required"
            )

    return findings


def discover_files(path):

    path = Path(path)

    if path.is_file():
        return [path]

    if not path.is_dir():
        raise FileNotFoundError(path)

    return sorted(
        list(path.rglob("*.yaml"))
        + list(path.rglob("*.yml"))
    )


def scan(path):

    findings = []
    errors = []

    files = discover_files(path)

    resources_scanned = 0

    supported_kinds = {
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding"
    }

    for file in files:

        try:

            with file.open(
                encoding="utf-8-sig"
            ) as stream:

                documents = list(
                    yaml.safe_load_all(stream)
                )

            for document in documents:

                if not isinstance(document, dict):
                    continue

                if document.get("kind") not in supported_kinds:
                    continue

                resources_scanned += 1

                results = audit_document(document)

                for result in results:
                    result["file"] = str(file)

                findings.extend(results)

        except (OSError, yaml.YAMLError) as error:

            errors.append({
                "file": str(file),
                "error": str(error)
            })

    summary = Counter(
        finding["severity"]
        for finding in findings
    )

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "target": str(path),

        "files_scanned": len(files),

        "resources_scanned": resources_scanned,

        "total_findings": len(findings),

        "summary": {
            level: summary.get(level, 0)
            for level in SEVERITY
        },

        "findings": findings,

        "scan_errors": errors
    }


def print_report(report):

    print("\nKubeShield RBAC Security Auditor")
    print("=" * 60)

    print(
        f"Resources scanned: "
        f"{report['resources_scanned']}"
    )

    print(
        f"Total findings: "
        f"{report['total_findings']}"
    )

    for level, count in report["summary"].items():

        print(f"{level.upper()}: {count}")

    for finding in report["findings"]:

        print("\n" + "-" * 60)

        print(
            f"[{finding['severity'].upper()}] "
            f"{finding['rule']}"
        )

        print(f"Resource: {finding['resource']}")

        print(f"Problem: {finding['message']}")

        print(
            f"Recommendation: "
            f"{finding['recommendation']}"
        )

    for error in report["scan_errors"]:

        print(f"SCAN ERROR: {error}")


def save_report(report, output):

    path = Path(output)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--path",
        default="kubernetes/security"
    )

    parser.add_argument(
        "--output",
        default="reports/rbac_audit.json"
    )

    parser.add_argument(
        "--fail-on",
        choices=[
            "critical",
            "high",
            "medium",
            "low",
            "none"
        ],
        default="none"
    )

    args = parser.parse_args()

    try:

        report = scan(args.path)

        print_report(report)

        save_report(report, args.output)

    except Exception as error:

        print(f"ERROR: {error}")

        raise SystemExit(2)

    if (
        report["scan_errors"]
        or report["resources_scanned"] == 0
    ):
        raise SystemExit(2)

    if args.fail_on != "none":

        threshold = SEVERITY[args.fail_on]

        for finding in report["findings"]:

            if SEVERITY[finding["severity"]] >= threshold:

                raise SystemExit(1)

    raise SystemExit(0)