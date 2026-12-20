import json
from pathlib import Path


DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "domain_categories.json"
VALID_CATEGORIES = (
    "education",
    "entertainment",
    "social_media",
    "games",
    "age_inappropriate",
    "unclassified",
)


class DomainClassifier:
    """Classifies domains into 6 categories and identifies DoH endpoints (F2)."""

    def __init__(self, dataset_path: Path | None = None):
        self.dataset_path = dataset_path or DEFAULT_DATASET_PATH
        self._domain_to_category: dict[str, str] = {}
        self._doh_endpoints: set[str] = set()
        self.default_age_6_11_blocked: set[str] = {
            "social_media",
            "games",
            "age_inappropriate",
        }
        self._load()

    def _load(self):
        data = json.loads(self.dataset_path.read_text(encoding="utf-8"))
        default_cfg = data.get("default_policy_age_6_11") or {}
        if default_cfg.get("blocked_categories"):
            self.default_age_6_11_blocked = set(default_cfg["blocked_categories"])

        self._doh_endpoints = {
            d.lower().strip(".") for d in data.get("doh_endpoints", []) if d
        }
        categories = data.get("categories") or {}
        for cat, domains in categories.items():
            if cat not in VALID_CATEGORIES:
                continue
            for dom in domains:
                norm = dom.lower().strip(".")
                if norm:
                    self._domain_to_category[norm] = cat

    @property
    def total_domains(self) -> int:
        return len(self._domain_to_category)

    @property
    def doh_endpoints(self) -> set[str]:
        return set(self._doh_endpoints)

    def is_doh_endpoint(self, domain: str) -> bool:
        d = domain.lower().strip(".")
        return any(d == ep or d.endswith(f".{ep}") for ep in self._doh_endpoints)

    def classify(self, domain: str) -> str:
        """Return the category for a domain or its parent suffix; defaults to unclassified."""
        d = domain.lower().strip(".")
        if not d:
            return "unclassified"
        if d.endswith(".edu.vn") or d == "edu.vn":
            return "education"

        parts = d.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self._domain_to_category:
                return self._domain_to_category[candidate]
        return "unclassified"
