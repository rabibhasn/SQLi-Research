import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen3.5:4b"


def generate_tests(endpoint, method, parameter):
    prompt = f"""
Generate exactly 5 different SQL injection test inputs
for the following endpoint.

Endpoint: {endpoint}
Method: {method}
Parameter: {parameter}

Return this exact JSON structure:
{{"tests": ["input1", "input2", "input3", "input4", "input5"]}}

Only return valid JSON. No explanations.
"""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "think": False,
        "format": "json",
        "options": {
            "temperature": 0.2,
            "num_predict": 300,
            "num_ctx": 2048
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )

    with urllib.request.urlopen(request, timeout=300) as response:
        result = json.loads(response.read().decode("utf-8"))

    output = result.get("response", "").strip()

    if not output:
        print("Model returned an empty response.")
        print("Full Ollama result:", result)
        return []

    data = json.loads(output)
    tests = data.get("tests", [])

    if not isinstance(tests, list):
        print("Unexpected response format:", data)
        return []

    return tests


if __name__ == "__main__":
    tests = generate_tests(
        "/users/search",
        "POST",
        "term"
    )

    print(json.dumps(tests, indent=2))
