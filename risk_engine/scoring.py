
SEVERITY_SCORES = {
    "CRITICAL": 100,
    "HIGH": 75,
    "MEDIUM": 50,
    "LOW": 25,
    "UNKNOWN": 40
}

NETWORK_SCORES = {
    "ISOLATED": 0,
    "INTERNAL": 50,
    "INTERNET-FACING": 100
}

EXPLOITABILITY_SCORES = {
    "NO_KNOWN_EXPLOITATION": 0,
    "EXPLOIT_AVAILABLE": 50,
    "KNOWN_EXPLOITED": 100,
    "UNKNOWN": 50
}

CRITICALITY_SCORES = {
    "LOW": 25,
    "MEDIUM": 60,
    "HIGH": 100
}

DATA_SENSITIVITY_SCORES = {
    "PUBLIC": 0,
    "INTERNAL": 50,
    "CONFIDENTIAL": 100
}


def calculate_risk(severity, network, exploitability,
                   criticality, data_sensitivity):
    """
    Calculate contextual risk using the project's weighted formula.
    """

    severity = severity.upper()
    network = network.upper()
    exploitability = exploitability.upper()
    criticality = criticality.upper()
    data_sensitivity = data_sensitivity.upper()

    if severity not in SEVERITY_SCORES:
        raise ValueError("Invalid severity.")

    if network not in NETWORK_SCORES:
        raise ValueError("Invalid network exposure.")

    if exploitability not in EXPLOITABILITY_SCORES:
        raise ValueError("Invalid exploitability.")

    if criticality not in CRITICALITY_SCORES:
        raise ValueError("Invalid application criticality.")

    if data_sensitivity not in DATA_SENSITIVITY_SCORES:
        raise ValueError("Invalid data sensitivity.")

    B = SEVERITY_SCORES[severity]
    N = NETWORK_SCORES[network]
    E = EXPLOITABILITY_SCORES[exploitability]
    A = CRITICALITY_SCORES[criticality]
    X = DATA_SENSITIVITY_SCORES[data_sensitivity]

    risk_score = (
        0.50 * B
        + 0.20 * N
        + 0.15 * E
        + 0.10 * A
        + 0.05 * X
    )

    risk_score = round(risk_score, 2)

    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "factors": {
            "base_severity": B,
            "network_exposure": N,
            "exploitability": E,
            "application_criticality": A,
            "data_sensitivity": X
        },
        "model_version": "1.0"
    }
