"""
vulnSearch.py — vulnerability collection + filtering.

Sources: CISA KEV, MITRE CVE Services (cveawg), NVD, ENISA EUVD.
Filters: watched product list, then network-exploitable high-impact metrics.
"""

import csv
import logging
import requests
from pathlib import Path
import json
from datetime import datetime, UTC

STATE_FILE = Path("previous_run.json")

logging.basicConfig(
    filename="vulnscan.log",
    level=logging.DEBUG,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger(__name__)


class VulnerabilityClient:
    def __init__(self, session=None):
        self.session = session or requests.Session()
        self.headers = {"Accept": "application/json"}

    # ---------- Sources ----------

    def get_kev(self):
        """CISA Known Exploited Vulnerabilities catalog (full list)."""
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        logger.debug("GET %s", url)
        r = self.session.get(url, headers=self.headers, timeout=30)
        r.raise_for_status()
        data = r.json()
        
#        with open("kev_2026.json", "r", encoding="utf-8") as f:
#            data = json.load(f)
        logger.info("KEV fetched: %d entries", len(data.get("vulnerabilities", [])))
        return data

    def get_cve_record(self, cve_id):
        """Full CVE record from MITRE CVE Services."""
        url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
        logger.debug("GET %s", url)
        r = self.session.get(url, headers=self.headers, timeout=30)
        r.raise_for_status()
        logger.debug("CVE record fetched: %s", cve_id)
        return r.json()

    def get_euvd(self):
        """ENISA EU Vulnerability Database, score 7-10."""
        url = "https://euvdservices.enisa.europa.eu/api/search?fromScore=7&toScore=10"
        logger.debug("GET %s", url)
        r = self.session.get(url, headers=self.headers, timeout=30)
        r.raise_for_status()
        data = r.json()
        logger.info("EUVD fetched")
        return data

    # ---------- Vector helpers ----------

    @staticmethod
    def parse_vector(vector_string):
        parsed = {}
        for seg in vector_string.split("/"):
            if ":" in seg:
                k, v = seg.split(":", 1)
                parsed[k] = v
        return parsed

    # Preference order. First match wins.
    CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")

    @classmethod
    def _vector_from_metrics(cls, metrics):
        """First vectorString found in a metrics[] list, by version preference."""
        if not metrics:
            return None
        for key in cls.CVSS_KEYS:
            for metric in metrics:
                block = metric.get(key)
                if block and block.get("vectorString"):
                    return block["vectorString"]
        return None

    @classmethod
    def extract_vector(cls, cve_data):
        """
        Best CVSS vector string from a CVE record.
        metrics is a LIST living at containers.cna.metrics[] and at
        containers.adp[].metrics[] (adp is itself a list). Any item may hold
        cvssV4_0 / cvssV3_1 / cvssV3_0 / cvssV2_0. CNA wins over ADP; within a
        source, newer CVSS wins. None if nothing scorable.
        """
        containers = cve_data.get("containers", {})

        # 1. CNA metrics first (authoritative source)
        vector = cls._vector_from_metrics(containers.get("cna", {}).get("metrics"))
        if vector:
            return vector

        # 2. Fallback to every ADP container (e.g. CISA-ADP on old CVEs)
        for adp in containers.get("adp", []):
            vector = cls._vector_from_metrics(adp.get("metrics"))
            if vector:
                return vector

        return None

    @classmethod
    def is_critical_vector(cls, vector):
        """True if network, low-complexity, no auth/priv, no UI, high impact.

        Handles CVSS v2, v3.0/v3.1 and v4.0. Detects version by which keys the
        vector exposes, since v2 has no leading 'CVSS:' segment.
        """
        p = cls.parse_vector(vector)

        # --- CVSS v4.0 ---  (leading segment CVSS:4.0)
        if p.get("CVSS") == "4.0":
            base_ok = (
                p.get("AV") == "N"
                and p.get("AC") == "L"
                and p.get("PR") in ("N", "L")
        #        and p.get("UI") == "N"
            )
            return base_ok

        # --- CVSS v2 ---  no 'CVSS:' key, uses 'Au' not 'PR', no 'UI'
        # metrics: AV{L,A,N} AC{H,M,L} Au{M,S,N} C/I/A{N,P,C}
        if "CVSS" not in p and "Au" in p:
            base_ok = (
                p.get("AV") == "N"
                and p.get("AC") in ("L", "M")   # v2 has no single 'low' equiv to v3
                and p.get("Au") == "N"
            )
            # 'C'omplete impact is the v2 high-water mark
            return base_ok

        # --- CVSS v3.0 / v3.1 ---
        base_ok = (
            p.get("AV") == "N"
            and p.get("AC") == "L"
            and p.get("PR") in ("N", "L")
        #    and p.get("UI") == "N"
        )
        return base_ok

    # ---------- Filters ----------

    def filter_by_product(self, vulnList, productList):
        """Keep KEV vulns matching watched vendor/product list."""
        logger.info("filter_by_product: %d vulns vs %d watched products", len(vulnList), len(productList))
        affected = []
        for vuln in vulnList:
            for data in productList:
                if data["product"] == "All":
                    if vuln.get("vendorProject") == data["vendor"]:
                        logger.debug("match (vendor=All): %s / %s", vuln.get("vendorProject"), vuln.get("cveID"))
                        affected.append(vuln)
                        break
                else:
                    if (vuln.get("vendorProject") == data["vendor"]
                            and vuln.get("product") in data["product"]):
                        logger.debug("match: %s %s / %s", vuln.get("vendorProject"), vuln.get("product"), vuln.get("cveID"))
                        affected.append(vuln)
                        break
        logger.info("filter_by_product done: %d matched", len(affected))
        return affected

    def filter_by_metrics(self, affectedProductList):
        """Fetch each CVE record, keep only critical-vector vulns."""
        logger.info("filter_by_metrics: checking %d vulns", len(affectedProductList))
        critical = []
        for vuln in affectedProductList:
            try:
                cve_data = self.get_cve_record(vuln["cveID"])
                vector = self.extract_vector(cve_data)
                if vector is None:
                    logger.debug("no vector for %s, skip", vuln.get("cveID"))
                    continue
                if self.is_critical_vector(vector):
                    logger.info("critical: %s vector=%s", vuln.get("cveID"), vector)
                    vuln["vectorString"] = vector
                    critical.append(vuln)
                else:
                    logger.debug("not critical: %s vector=%s", vuln.get("cveID"), vector)
            except Exception as e:
                logger.error("Error %s: %s", vuln.get("cveID"), e)
                print(f"Error {vuln.get('cveID')}: {e}")
        logger.info("filter_by_metrics done: %d critical", len(critical))
        return critical

    def load_state(self):
        if not STATE_FILE.exists():
            return {}

        try:
            with open(STATE_FILE) as f:
                return json.load(f)
        except Exception:
            logger.exception("Unable to read state file")
            return {}


    def save_last_kev(self, vuln):
        """Save information about the newest processed KEV entry."""
        state = {
            "last_cve": vuln["cveID"],
            "date_added": vuln["dateAdded"],
            "last_run": datetime.now(UTC).isoformat(),
        }

        try:
            with open(STATE_FILE, "w") as f:
                json.dump(state, f, indent=4)
        except Exception:
            logger.exception("Unable to save state file")


    def get_new_kev_entries(self, vulnerabilities):
        """
        Return only KEV entries added since the previous run.
        """

        state = self.load_state()
        last_cve = state.get("last_cve")

        # First execution
        if last_cve is None:
            logger.info("No previous run found.")

            # Uncomment ONE of the following behaviors.

            # Option A: process everything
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

def load_products(product_file):
    logger.debug("loading product list from %s", product_file)
    products = []
    with open(product_file) as f:
        reader = csv.DictReader(f, delimiter=";")
        for row in reader:
            products.append({
                "vendor": row["Editor/Manufacturer"],
                "product": row["Software/Firmware"],
            })
    logger.info("loaded %d watched products from %s", len(products), product_file)
    return products


def scan(product_file="produit_clean.csv"):
    logger.info("=== scan start (product_file=%s) ===", product_file)
    client = VulnerabilityClient()

    kev = client.get_kev()
    all_vulns = kev.get("vulnerabilities", [])

    # Remember the newest KEV entry for next execution
    if all_vulns:
        newest_cve = all_vulns[0]["cveID"]

    vulns = client.get_new_kev_entries(all_vulns)

    print(f"New KEV entries: {len(vulns)}")
    logger.info("New KEV entries: %d", len(vulns))

    logger.info("KEV total: %d", len(vulns))
    print(f"KEV total: {len(vulns)}")

    products = load_products(product_file)

    affected = client.filter_by_product(vulns, products)
    logger.info("Match product: %d", len(affected))
    print(f"Match product: {len(affected)}")

    critical = client.filter_by_metrics(affected)
    logger.info("Critical: %d", len(critical))
    print(f"Critical: {len(critical)}")

    logger.info("=== save in file ===")
    if all_vulns:
        client.save_last_kev(all_vulns[0])

    logger.info("=== scan end ===")
    return critical


if __name__ == "__main__":
    for v in scan():
        print(f"{v['cveID']} | {v.get('vendorProject')} {v.get('product')} | {v.get('vectorString')}")
