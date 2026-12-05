import unittest

from scripts.rbac_audit import audit_document


def make_role(verbs, resources, groups=None):

    return {
        "kind": "Role",

        "metadata": {
            "name": "test-role"
        },

        "rules": [
            {
                "apiGroups": (
                    groups if groups is not None
                    else [""]
                ),
                "resources": resources,
                "verbs": verbs
            }
        ]
    }


def get_rules(document):

    return {
        finding["rule"]
        for finding in audit_document(document)
    }


class RBACAuditTests(unittest.TestCase):

    def test_secure_role(self):

        role = make_role(
            ["get", "list", "watch"],
            ["pods"]
        )

        self.assertEqual(
            audit_document(role),
            []
        )

    def test_wildcard_verbs(self):

        role = make_role(
            ["*"],
            ["pods"]
        )

        self.assertIn("RB001", get_rules(role))

    def test_wildcard_resources(self):

        role = make_role(
            ["get"],
            ["*"]
        )

        self.assertIn("RB002", get_rules(role))

    def test_wildcard_api_groups(self):

        role = make_role(
            ["get"],
            ["pods"],
            ["*"]
        )

        self.assertIn("RB003", get_rules(role))

    def test_secret_access(self):

        role = make_role(
            ["get", "list"],
            ["secrets"]
        )

        self.assertIn("RB004", get_rules(role))

    def test_sensitive_verbs(self):

        role = make_role(
            ["escalate"],
            ["roles"],
            ["rbac.authorization.k8s.io"]
        )

        self.assertIn("RB005", get_rules(role))

    def test_pod_exec(self):

        role = make_role(
            ["create"],
            ["pods/exec"]
        )

        self.assertIn("RB006", get_rules(role))

    def test_workload_modification(self):

        role = make_role(
            ["create", "patch"],
            ["deployments"],
            ["apps"]
        )

        self.assertIn("RB007", get_rules(role))

    def test_bulk_delete(self):

        role = make_role(
            ["deletecollection"],
            ["pods"]
        )

        self.assertIn("RB008", get_rules(role))

    def test_cluster_admin_binding(self):

        document = {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "name": "test-binding"
            },
            "roleRef": {
                "kind": "ClusterRole",
                "name": "cluster-admin"
            },
            "subjects": []
        }

        self.assertIn(
            "RB009",
            get_rules(document)
        )

    def test_broad_identity_group(self):

        document = {
            "kind": "RoleBinding",
            "metadata": {
                "name": "test-binding"
            },
            "subjects": [
                {
                    "kind": "Group",
                    "name": "system:authenticated"
                }
            ]
        }

        self.assertIn(
            "RB010",
            get_rules(document)
        )

    def test_default_service_account(self):

        document = {
            "kind": "RoleBinding",
            "metadata": {
                "name": "test-binding"
            },
            "subjects": [
                {
                    "kind": "ServiceAccount",
                    "name": "default"
                }
            ]
        }

        self.assertIn(
            "RB011",
            get_rules(document)
        )

    def test_cluster_role_binding(self):

        document = {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "name": "test-binding"
            },
            "subjects": []
        }

        self.assertIn(
            "RB012",
            get_rules(document)
        )


if __name__ == "__main__":
    unittest.main()