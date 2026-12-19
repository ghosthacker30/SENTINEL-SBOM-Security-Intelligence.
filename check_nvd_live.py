
from pprint import pprint
from app.nvd_client import fetch_cve, NVDAPIError

try:
    result = fetch_cve("CVE-2021-44228")

    if result is None:
        print("No CVE record returned by NVD.")
    else:
        pprint(result)

except NVDAPIError as error:
    print(f"NVD API error: {error}")
