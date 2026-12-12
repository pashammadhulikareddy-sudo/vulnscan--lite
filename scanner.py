
import requests

def check_security_headers(url):
    results = {}

    security_headers = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "Strict-Transport-Security"
    ]

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        for header in security_headers:
            if header in response.headers:
                results[header] = "Present"
            else:
                results[header] = "Missing"

    except requests.exceptions.RequestException as error:
        return {"Error": str(error)}

    return results
