import unittest

from scripts.security_audit import audit_document


def make_pod(security=None):

    return {
        "apiVersion": "v1",
        "kind": "Pod",

        "metadata": {
            "name": "test-pod"
        },

        "spec": {
            "automountServiceAccountToken": False,

            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,

                "seccompProfile": {
                    "type": "RuntimeDefault"
                }
            },

            "containers": [
                {
                    "name": "test-container",
                    "image": "example:v1",

                    "securityContext": security or {
                        "privileged": False,
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,

                        "capabilities": {
                            "drop": ["ALL"]
                        }
                    },

                    "resources": {
                        "requests": {
                            "cpu": "100m",
                            "memory": "128Mi"
                        },
                        "limits": {
                            "cpu": "500m",
                            "memory": "256Mi"
                        }
                    }
                }
            ]
        }
    }


def get_rules(document):

    return {
        finding["rule"]
        for finding in audit_document(document)
    }


class SecurityAuditTests(unittest.TestCase):

    def test_secure_container(self):

        document = make_pod()

        self.assertEqual(
            audit_document(document),
            []
        )

    def test_root_user(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "securityContext"
        ]["runAsUser"] = 0

        self.assertIn(
            "KS001",
            get_rules(document)
        )

    def test_privileged_container(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "securityContext"
        ]["privileged"] = True

        self.assertIn(
            "KS002",
            get_rules(document)
        )

    def test_privilege_escalation(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "securityContext"
        ]["allowPrivilegeEscalation"] = True

        self.assertIn(
            "KS003",
            get_rules(document)
        )

    def test_writable_filesystem(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "securityContext"
        ]["readOnlyRootFilesystem"] = False

        self.assertIn(
            "KS004",
            get_rules(document)
        )

    def test_capabilities(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "securityContext"
        ]["capabilities"] = {}

        self.assertIn(
            "KS005",
            get_rules(document)
        )

    def test_missing_seccomp(self):

        document = make_pod()

        del document["spec"]["securityContext"][
            "seccompProfile"
        ]

        self.assertIn(
            "KS007",
            get_rules(document)
        )

    def test_missing_resources(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "resources"
        ] = {}

        rules = get_rules(document)

        self.assertIn("KS008", rules)
        self.assertIn("KS009", rules)

    def test_latest_image(self):

        document = make_pod()

        document["spec"]["containers"][0][
            "image"
        ] = "nginx:latest"

        self.assertIn(
            "KS010",
            get_rules(document)
        )

    def test_host_network(self):

        document = make_pod()

        document["spec"]["hostNetwork"] = True

        self.assertIn(
            "KS011",
            get_rules(document)
        )

    def test_service_account_token(self):

        document = make_pod()

        document["spec"][
            "automountServiceAccountToken"
        ] = True

        self.assertIn(
            "KS014",
            get_rules(document)
        )

    def test_host_path(self):

        document = make_pod()

        document["spec"]["volumes"] = [
            {
                "name": "host-volume",

                "hostPath": {
                    "path": "/"
                }
            }
        ]

        self.assertIn(
            "KS015",
            get_rules(document)
        )


if __name__ == "__main__":
    unittest.main()