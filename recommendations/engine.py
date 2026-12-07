
def generate_recommendation(finding):
    """
    Generate remediation guidance for a security finding.
    Does not expose secret values or invent package versions.
    """

    title = (finding.title or "").lower()
    category = (finding.category or "").lower()
    vulnerability_id = (finding.vulnerability_id or "").upper()
    package = finding.package_name
    fixed_version = finding.fixed_version

    # 1. Dockerfile: running as root
    if "root" in title or vulnerability_id == "DS-0002":
        return (
            "Avoid running the application as root. "
            "Create a dedicated non-root user in the Dockerfile "
            "and switch to that user using the USER instruction. "
            "Rebuild the image and run the security scan again."
        )

    # 2. Dockerfile: missing HEALTHCHECK
    if "healthcheck" in title or vulnerability_id == "DS-0026":
        return (
            "Add an appropriate HEALTHCHECK instruction to the Dockerfile. "
            "Use a command that verifies whether the application is healthy. "
            "Rebuild the image and verify the health status."
        )

    # 3. Secret detection
    if "secret" in category or "secret" in title:
        return (
            "Revoke and rotate the exposed credential immediately. "
            "Remove the secret from the source and use a secure "
            "secret-management mechanism. Check repository history "
            "and rescan without exposing the secret value."
        )

    # 4. Image vulnerability with an available fixed version
    if package and fixed_version:
        return (
            f"Upgrade the affected package '{package}' "
            f"to version '{fixed_version}' or a later supported "
            "patched version. Rebuild the Docker image and rescan it."
        )

    # 5. Image vulnerability without a known fix
    if package and vulnerability_id.startswith("CVE-"):
        return (
            f"Review vulnerability {vulnerability_id} affecting "
            f"package '{package}'. No fixed version was provided "
            "by the scanner. Check the package maintainer's security "
            "advisories, consider a patched base image or removing "
            "the unnecessary package, and rescan."
        )

    # 6. Generic Dockerfile misconfiguration
    if "misconfiguration" in category or "misconfig" in category:
        return (
            "Review the Dockerfile security finding and its description. "
            "Apply the configuration correction recommended by the "
            "scanner, rebuild the image, and perform another scan."
        )

    # 7. Generic fallback
    return (
        "Review the finding description and severity. Investigate "
        "the affected component, apply the appropriate security fix, "
        "and perform another scan to verify the result."
    )
