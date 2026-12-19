
from pprint import pprint
from app.epss_client import fetch_epss, EPSSAPIError

try:
    result = fetch_epss("CVE-2021-44228")
    pprint(result)

except EPSSAPIError as error:
    print(f"EPSS API error: {error}")
