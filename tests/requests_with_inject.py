# Used by the test: test_inject.py::test_requests_work_with_inject

import sys

import truststore

truststore.inject_into_ssl()

import requests

resp = requests.request("GET", sys.argv[1])
assert resp.status_code == 200

sys.exit(resp.status_code)
