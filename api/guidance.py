"""Developer checks for matched rule families. Never interpolate request data."""
GUIDANCE = {
    "SQLi": "Check parameter binding in database calls. Replay ordinary quoted text and signed cart values.",
    "XSS": "Check output escaping and the editor’s allowed markup. Verify a saved paragraph renders as intended.",
    "CMDi": "Check that input stays in data arguments. Test legitimate punctuation in names.",
    "PathTraversal": "Verify file access stays in the intended directory. Test nested folder names.",
    "SSRF": "Review permitted destinations and redirects. Check a documented integration URL.",
    "XXE": "Check the XML parser’s external resource settings. Replay a valid import.",
    "SSTI": "Keep submitted text separate from template source. Verify editor placeholders survive saving.",
    "Log4Shell": "Check the logging library version and verify that template text stays literal in logs.",
    "Shellshock": "Review legacy CGI handling and shell updates. Verify normal headers still work.",
    "HTTPSmuggling": "Compare framing rules at the proxy and application. Verify a normal upload end to end.",
    "RouteProfile": "Compare the route and field types with the application contract. Preview any correction before publishing.",
}


def explanation(result):
    source = result["decision_source"]
    if source == "default":
        return "No rule or policy raised the risk score."
    if source == "heuristic":
        return "Request characteristics raised the score without a direct rule match."
    if source == "policy":
        return "The active application policy raised the final score."
    if result["ml_changed_verdict"]:
        return "The model and matched rules together changed the verdict."
    return "A rule matched. Its severity contributes to the final score."


def decision_details(result):
    """Describe the actual decision, without echoing any inspected request text."""
    from core.engine import BLOCK_THRESHOLD, MONITOR_THRESHOLD, SEVERITY_SCORE
    blocking = []
    advisory = []
    for rule in result["matched_rules"]:
        group = blocking if SEVERITY_SCORE[rule["severity"]] >= BLOCK_THRESHOLD else advisory
        group.append(rule["id"])
    return dict(block_threshold=BLOCK_THRESHOLD, monitor_threshold=MONITOR_THRESHOLD,
                independent_blockers=blocking, other_matches=advisory,
                without_model=result["without_model_verdict"], final=result["verdict"],
                model_changed=result["ml_changed_verdict"])
