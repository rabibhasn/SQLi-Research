
import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen3.5:4b"


def analyse_results(filename, application):
    with open(filename, "r") as file:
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
You are analysing SQL injection test results.

Application: {application}

Examine the HTTP evidence below.

Determine whether each test indicates:
- Possible SQL injection
- No clear evidence of SQL injection
- Server error requiring investigation

Consider HTTP status codes and response content.
Do not classify HTTP 200 alone as proof of security.
Do not classify HTTP 500 alone as proof of SQL injection.

Evidence:
{json.dumps(evidence)}

Return JSON with this structure:
{{
  "application": "{application}",
  "overall_assessment": "assessment",
  "findings": [
    {{
      "payload": "test input",
      "assessment": "assessment",
      "reason": "brief explanation"
    }}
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
            "num_predict": 500,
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

    output_file = application.lower() + "_analysis.json"

    with open(output_file, "w") as file:
        json.dump(analysis, file, indent=4)

    print(json.dumps(analysis, indent=4))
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
