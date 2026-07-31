"""
Low-level Splunk REST API client.

This layer speaks HTTP only. It knows how to:
  1. Dispatch an SPL search job          (POST /services/search/jobs)
  2. Poll the job until it is done        (GET  /services/search/jobs/{sid})
  3. Retrieve the results                 (GET  /services/search/jobs/{sid}/results)

It performs Basic authentication over HTTPS and, for development environments,
allows self-signed certificates (equivalent to ``curl -k``). It translates
transport-level problems into the typed exceptions from ``splunk_models`` so the
service layer can handle them uniformly. It contains no IOC or formatting logic.
"""
import time

import requests
from requests.auth import HTTPBasicAuth

from config import Config
from splunk_models import (
    SplunkAuthenticationError,
    SplunkSearchTimeoutError,
    SplunkUnavailableError,
)


class SplunkClient:
    """Thin wrapper over the Splunk search REST endpoints."""

    def __init__(
        self,
        host: str = None,
        port: str = None,
        username: str = None,
        password: str = None,
        verify_ssl: bool = None,
        search_timeout: int = None,
        poll_interval: float = 1.0,
    ):
        self.host = host if host is not None else Config.SPLUNK_HOST
        self.port = str(port if port is not None else Config.SPLUNK_PORT)
        self.username = username if username is not None else Config.SPLUNK_USERNAME
        self.password = password if password is not None else Config.SPLUNK_PASSWORD
        self.verify_ssl = verify_ssl if verify_ssl is not None else Config.SPLUNK_VERIFY_SSL
        self.search_timeout = (
            search_timeout if search_timeout is not None else Config.SPLUNK_SEARCH_TIMEOUT
        )
        self.poll_interval = poll_interval

        self.base_url = f"https://{self.host}:{self.port}"
        self.auth = HTTPBasicAuth(self.username, self.password)

        if not self.verify_ssl:
            # Suppress the noisy warning that urllib3 emits for each request when
            # certificate verification is disabled (expected in dev with -k).
            try:
                from urllib3.exceptions import InsecureRequestWarning
                requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
            except Exception:  # pragma: no cover - best-effort warning suppression
                pass

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #
    def _raise_for_auth(self, response) -> None:
        """Convert 401/403 responses into a typed authentication error."""
        if response.status_code in (401, 403):
            raise SplunkAuthenticationError(
                f"Splunk authentication failed (HTTP {response.status_code}). "
                "Check SPLUNK_USERNAME / SPLUNK_PASSWORD."
            )

    # ------------------------------------------------------------------ #
    # Step 1 - dispatch a search job
    # ------------------------------------------------------------------ #
    def create_search_job(self, spl_query: str) -> str:
        """
        POST an SPL search and return the created search id (sid).

        The query is sent as ``search=...`` (URL-encoded by requests). Splunk
        requires the SPL to start with a search command; callers are expected to
        pass a fully-formed query (e.g. ``search index=main ...``).
        """
        url = f"{self.base_url}/services/search/jobs"
        try:
            response = requests.post(
                url,
                data={"search": spl_query, "output_mode": "json"},
                auth=self.auth,
                verify=self.verify_ssl,
                timeout=self.search_timeout,
            )
        except requests.exceptions.RequestException as e:
            raise SplunkUnavailableError(f"Could not reach Splunk at {self.base_url}: {e}")

        self._raise_for_auth(response)

        if response.status_code not in (200, 201):
            raise SplunkUnavailableError(
                f"Splunk returned HTTP {response.status_code} dispatching search: "
                f"{response.text[:300]}"
            )

        try:
            sid = response.json().get("sid")
        except ValueError:
            raise SplunkUnavailableError("Splunk search response was not valid JSON.")

        if not sid:
            raise SplunkUnavailableError("Splunk did not return a search id (sid).")
        return sid

    # ------------------------------------------------------------------ #
    # Step 1b - wait for the job to complete
    # ------------------------------------------------------------------ #
    def wait_for_job(self, sid: str) -> None:
        """
        Poll a search job until it reports ``isDone`` or the timeout elapses.

        Raises SplunkSearchTimeoutError if the job does not finish in time.
        """
        url = f"{self.base_url}/services/search/jobs/{sid}"
        deadline = self.search_timeout
        waited = 0.0

        while True:
            try:
                response = requests.get(
                    url,
                    params={"output_mode": "json"},
                    auth=self.auth,
                    verify=self.verify_ssl,
                    timeout=self.search_timeout,
                )
            except requests.exceptions.RequestException as e:
                raise SplunkUnavailableError(f"Could not reach Splunk at {self.base_url}: {e}")

            self._raise_for_auth(response)

            if response.status_code == 200:
                try:
                    entry = response.json().get("entry", [])
                    if entry:
                        content = entry[0].get("content", {})
                        if content.get("isDone"):
                            return
                        # A failed dispatch surfaces as dispatchState == FAILED.
                        if content.get("dispatchState") == "FAILED":
                            raise SplunkUnavailableError("Splunk reported the search job FAILED.")
                except ValueError:
                    raise SplunkUnavailableError("Splunk job status response was not valid JSON.")

            if waited >= deadline:
                raise SplunkSearchTimeoutError(
                    f"Splunk search {sid} did not complete within {deadline}s."
                )

            time.sleep(self.poll_interval)
            waited += self.poll_interval

    # ------------------------------------------------------------------ #
    # Step 2 - retrieve results
    # ------------------------------------------------------------------ #
    def get_results(self, sid: str, count: int = 0) -> list:
        """
        GET the results for a completed search job.

        Args:
            sid: The search id returned by create_search_job.
            count: Maximum number of rows to return (0 = Splunk default/all).

        Returns:
            A list of result rows (each a dict of field -> value).
        """
        url = f"{self.base_url}/services/search/jobs/{sid}/results"
        try:
            response = requests.get(
                url,
                params={"output_mode": "json", "count": count},
                auth=self.auth,
                verify=self.verify_ssl,
                timeout=self.search_timeout,
            )
        except requests.exceptions.RequestException as e:
            raise SplunkUnavailableError(f"Could not reach Splunk at {self.base_url}: {e}")

        self._raise_for_auth(response)

        if response.status_code != 200:
            raise SplunkUnavailableError(
                f"Splunk returned HTTP {response.status_code} fetching results: "
                f"{response.text[:300]}"
            )

        try:
            return response.json().get("results", [])
        except ValueError:
            raise SplunkUnavailableError("Splunk results response was not valid JSON.")

    # ------------------------------------------------------------------ #
    # Convenience: full run
    # ------------------------------------------------------------------ #
    def run_search(self, spl_query: str, count: int = 0) -> list:
        """Dispatch a search, wait for completion and return its results."""
        sid = self.create_search_job(spl_query)
        self.wait_for_job(sid)
        return self.get_results(sid, count=count)
