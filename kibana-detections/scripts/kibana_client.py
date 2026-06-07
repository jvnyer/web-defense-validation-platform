from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

SCRIPT_DIR = Path(__file__).resolve().parent
KIBANA_DETECTIONS_ROOT = SCRIPT_DIR.parent
REPO_ROOT = KIBANA_DETECTIONS_ROOT.parent

RULES_DIR = KIBANA_DETECTIONS_ROOT / "rules"
EXPORTS_DIR = KIBANA_DETECTIONS_ROOT / "exports"


class KibanaClient:
    def __init__(
        self,
        kibana_url: str,
        username: str,
        password: str,
        verify_ssl: bool = False,
    ) -> None:
        self.kibana_url = kibana_url.rstrip("/")
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(username, password)
        self.session.verify = verify_ssl
        self.session.headers.update({
            "kbn-xsrf": "true",
            "Content-Type": "application/json",
        })

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        data: Any = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> requests.Response:
        return self.session.request(
            method=method,
            url=f"{self.kibana_url}{path}",
            params=params,
            json=json_body,
            data=data,
            headers=headers,
            timeout=60,
        )

    def get_rule_by_rule_id(self, rule_id: str) -> Optional[Dict[str, Any]]:
        response = self.request(
            "GET",
            "/api/detection_engine/rules",
            params={"rule_id": rule_id},
        )

        if response.status_code == 404:
            return None

        response.raise_for_status()
        return response.json()

    def create_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        response = self.request(
            "POST",
            "/api/detection_engine/rules",
            json_body=rule,
        )
        response.raise_for_status()
        return response.json()

    def update_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        response = self.request(
            "PUT",
            "/api/detection_engine/rules",
            json_body=rule,
        )
        response.raise_for_status()
        return response.json()

    def find_rules(self, per_page: int = 1000) -> Dict[str, Any]:
        response = self.request(
            "GET",
            "/api/detection_engine/rules/_find",
            params={"per_page": per_page},
        )
        response.raise_for_status()
        return response.json()


def load_config_from_env() -> dict[str, Any]:
    return {
        "kibana_url": os.getenv("KIBANA_URL", "https://192.168.56.104:5601"),
        "username": os.getenv("KIBANA_USERNAME", "elastic"),
        "password": os.getenv("KIBANA_PASSWORD", "elasticlab000"),
        "verify_ssl": os.getenv("KIBANA_VERIFY_SSL", "false").lower() == "true",
    }


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_execution_log(script_name: str, run_stamp: str, data: dict[str, Any]) -> Path:
    log_dir = EXPORTS_DIR / "logs" / script_name
    log_dir.mkdir(parents=True, exist_ok=True)

    log_path = log_dir / f"{script_name}-run-{run_stamp}.json"
    write_json(log_path, data)

    print(f"Execution log written to: {log_path}")
    return log_path
