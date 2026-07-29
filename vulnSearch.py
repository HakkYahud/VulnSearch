import csv
import logging
import requests
from pathlib import Path
import json
from datetime import datetime, timezone, timedelta

NOW = datetime.now(timezone.utc)
SEARCHTIME = NOW - timedelta(days=3)
SEARCHTIME = SEARCHTIME.isoformat(timespec="milliseconds").replace("+00:00", "Z")
NOW = NOW.isoformat(timespec="milliseconds").replace("+00:00", "Z")


KEV_FILE = Path("kev_run.json")
NVD_FILE = Path("nvd_run.json")

logging.basicConfig(
    filename="vulnscan.log",
    level=logging.DEBUG,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)

URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
URL_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

class VulnerabilityClient:
    def __init__(self):
        self.session = requests.Session()
        self.headers = {"Accept": "application/json"}

    def get_kev(self):
        """CISA Known Exploited Vulnerabilities catalog (full list)."""
        logger.debug(f"GET {URL_KEV}")
        r = self.session.get(URL_KEV, headers=self.headers)
        data = r.json()
        logger.info("KEV fetched: %d entries", len(data.get("vulnerabilities", [])))
        all_vulns = data.get("vulnerabilities", [])

        vulns = self.get_new_kev_entries(all_vulns)

        print(f"New KEV entries: {len(vulns)}")
        logger.info("New KEV entries: %d", len(vulns))

        logger.info("KEV total: %d", len(vulns))
        print(f"KEV total: {len(vulns)}")

        logger.info("=== save in file ===")
        if all_vulns:
            self.save_last_run(all_vulns[0], "kev")

        logger.info("=== scan end ===")
        return vulns

    def get_nvd(self, startDate=SEARCHTIME):
        vulnerabilities = []
        start = 0
        results_per_page = 100

        while True:
            params = {
                "cvssV3Severity": "CRITICAL",
                "cvssV3Metrics": "AV:N/AC:L/PR:N/UI:N",
                "pubStartDate": startDate,
                "pubEndDate": NOW,
                "resultsPerPage": results_per_page,
                "startIndex": start
            }
            
            r = self.session.get(URL_NVD, headers=self.headers, params=params)
            data = r.json()
            for vuln in data.get("vulnerabilities"):
                nvdFields = ["id", "product", "published", "versions", "baseScore", "vectorString"]
                vulnObject = self.find_keys(vuln, nvdFields)
                vulnerabilities.append(vulnObject)

            if len(vulnerabilities) > 0:
                self.save_last_run(vulnerabilities[-1], "nvd")
            else:
                print("No new vuln from NVD")

            return vulnerabilities

    def find_keys(self, data, keys, vulnObject=None):
        if vulnObject is None:
            vulnObject = {}
        for key in keys[:]:
            if isinstance(data, dict):
                for k,v in data.items():
                    if k == key:
                        vulnObject[k] = v
                        keys.remove(key)
                    self.find_keys(v, keys, vulnObject)
            elif isinstance(data, list):
                for i in data:
                    self.find_keys(i, keys, vulnObject)
        return vulnObject


    def save_last_run(self, vuln, db):

        if db == "kev":
            SAVE_FILE = KEV_FILE
            state = {
                "last_cve": vuln["cveID"],
                "date_added": vuln["dateAdded"],
                "last_run": datetime.now(timezone.utc).isoformat(),
            }
        elif db == "nvd":
            SAVE_FILE = NVD_FILE
            state = {
                "last_cve": vuln["id"],
                "date_added": vuln["published"],
                "last_run": datetime.now(timezone.utc).isoformat(),
            }

        try:
            with open(SAVE_FILE, "w") as f:
                json.dump(state, f, indent=4)
        except Exception:
            logger.exception("Unable to save state file")

    def load_state(self, db):
        if db == "kev":
            SAVE_FILE = KEV_FILE
        elif db == "nvd":
            SAVE_FILE = NVD_FILE

        try:
            with open(SAVE_FILE) as f:
                return json.load(f)
        except Exception:
            logger.exception("Unable to read state file")
            return {}

    def get_new_kev_entries(self, vulnerabilities):
        """
        Return only KEV entries added since the previous run.
        """

        state = self.load_state("kev")
        last_cve = state.get("last_cve")

        # First execution
        if last_cve is None:
            logger.info("No previous run found.")
            return vulnerabilities

            # Option B: process nothing
            # return []

        new_entries = []

        for vuln in vulnerabilities:
            if vuln["cveID"] == last_cve:
                break

            new_entries.append(vuln)

        logger.info("Found %d new KEV entries", len(new_entries))
        return new_entries

    def get_new_nvd_entries(self, vulnerabilities):
        state = self.load_state("nvd")



if __name__ == "__main__":
    print("--- KEV ---")
    client = VulnerabilityClient()
    for v in client.get_kev():
        print(f"{v['cveID']} | {v.get('vendorProject')} {v.get('product')}")

    print("--- NVD ---")
    nvd_save_info = client.load_state("nvd")
    logger.info(nvd_save_info)
    if nvd_save_info.get("date_added") is not None:
        nvd_date = datetime.fromisoformat(nvd_save_info.get("date_added"))
        new_date = nvd_date + timedelta(milliseconds=1)
        new_date_search = new_date.isoformat(timespec='milliseconds')

        for n in client.get_nvd(new_date_search):
            print(n)
    else: 
        for n in client.get_nvd():
            print(n)

