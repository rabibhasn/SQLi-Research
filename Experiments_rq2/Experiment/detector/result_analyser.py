
import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen3.5:4b"


def analyse_results(filename, application):
    with open(filename, "r", encoding="utf-8") as file:
        results = json.load(file)

    evidence = []

    for item in results:
        evidence.append({
            "payload": item["payload"],
            "status_code": item["status_code"],
            "response_length": item["response_length"],
            "response_body": item["response_body"]
        })

    prompt = f"""
You are evaluating the HTTP responses from SQL injection tests.

Application: {application}

Your task is to interpret the evidence carefully.
Evaluate each payload independently.

Use ONLY these four classifications:

1. "Evidence consistent with successful SQL injection"
   Use this only when the response demonstrates behaviour
   consistent with unintended SQL query manipulation, such as
   returning records beyond the expected search results.

2. "Database error without demonstrated successful injection"
   Use this when the response contains SQL/database errors,
   but there is no evidence that the intended query was
   successfully manipulated.

3. "No clear evidence of SQL injection"
   Use this when the response does not demonstrate successful
   query manipulation or a relevant database error.

4. "Inconclusive"
   Use this when the available response evidence is insufficient
   to make a reliable assessment.

IMPORTANT EVALUATION RULES:

- HTTP 200 does not automatically mean the application is secure.
- HTTP 500 does not automatically mean SQL injection succeeded.
- A database syntax error shows that the input reached database
  processing, but does not prove successful exploitation.
- Returning unexpected records can indicate successful query
  manipulation.
- Do not assume input sanitisation without evidence.
- Do not claim that authentication was bypassed unless the
  response demonstrates successful authentication.
- Do not invent behaviour that is not visible in the evidence.
- Do not claim definitive confirmation when baseline or control
  comparisons are unavailable.
- If evidence is insufficient, explicitly say what is missing.

Evidence:
{json.dumps(evidence, ensure_ascii=False)}

Return valid JSON using exactly this structure:

{{
    "application": "{application}",
    "overall_assessment": "brief overall interpretation",
    "findings": [
        {{
            "payload": "original test input",
            "assessment": "one of the four classifications",
            "reason": "brief explanation based only on the evidence"
        }}
    ],
    "limitations": [
        "limitations of the available HTTP evidence"
    ]
}}

Return only valid JSON.
"""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "think": False,
        "format": "json",
        "options": {
            "temperature": 0.1,
            "num_predict": 700,
            "num_ctx": 4096
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )

    with urllib.request.urlopen(request, timeout=300) as response:
        result = json.loads(response.read().decode("utf-8"))

    analysis = json.loads(result["response"])

    output_file = application.lower() + "_analysis_v2.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(analysis, file, indent=4, ensure_ascii=False)

    print(json.dumps(analysis, indent=4, ensure_ascii=False))
    print("Analysis saved:", output_file)


if __name__ == "__main__":
    analyse_results(
        "vulnerable_users_search.json",
        "Vulnerable"
    )

    analyse_results(
        "secure_users_search.json",
        "Secure"
    )
