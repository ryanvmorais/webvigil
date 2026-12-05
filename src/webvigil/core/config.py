"""
Scan configuration: the pydantic model, TOML loading, and CLI-override merging.

Precedence is CLI flag > config file > model default. The model mirrors
``webvigil.example.toml`` exactly and rejects unknown keys (RF-26).
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from webvigil import __version__
from webvigil.core.errors import ConfigError
from webvigil.core.findings import ScanMode
from webvigil.core.secrets import Secret, SecretKind
from webvigil.core.target import Scope
from webvigil.core.urls import display_path, has_userinfo

# Type aliases (PEP 695) for the two closed sets that appear in the CLI help and
# in the report section, kept in one place so the wording never drifts.
type _FailOn = Literal["none", "info", "low", "medium", "high", "critical"]
type _Format = Literal["json", "sarif", "html", "md"]

# Names the running release, so a target's logs show which version scanned. The product token
# stays "WebVigil": robots.txt groups match on it, not on the version.
DEFAULT_USER_AGENT = f"WebVigil/{__version__} (+https://github.com/ryanvmorais/webvigil)"


class _Section(BaseModel):
    """Base for every config section: unknown keys are a hard error (RF-26)."""

    model_config = ConfigDict(extra="forbid")


def _refuse_userinfo(raw: str | None) -> str | None:
    """
    Refuse a URL setting that carries a credential (``user:password@``).

    The scan never sends a credential written into a URL, so it is refused instead of dropped
    without a word (spec 024, RF-09). The message names no value: pydantic gives the setting's
    location, and :func:`describe_validation_error` drops the input.

    Args:
        raw (str | None): The configured URL, or a file path for ``[scan] openapi``.

    Returns:
        str | None: ``raw`` unchanged when its authority holds no ``@``. A file path or a
            relative URL has no authority and passes.

    Raises:
        ValueError: If ``raw`` carries a credential.
    """
    if raw is not None and has_userinfo(raw):
        raise ValueError("a credential in a URL is not used: take it out of the URL")
    return raw


class ScanSection(_Section):
    """
    The ``[scan]`` table: crawl breadth and politeness.

    Attributes:
        mode (ScanMode): Passive (default) or Active.
        scope (Scope): How wide the crawl may reach. Defaults to
            :attr:`~webvigil.core.target.Scope.HOST`.
        max_pages (int): Hard cap on pages fetched by the crawler. Defaults
            to 50.
        follow_robots (bool): Honour ``robots.txt``. Defaults to ``True``.
        submit_forms (bool): Submit safe ``GET`` forms — search, filters —
            during the crawl to widen the surface (spec 007, RF-06). ``POST``
            forms are never submitted by this switch. Defaults to ``True``.
        submit_post_forms (bool): Let the crawler submit candidate ``POST``
            forms and the ``POST`` operations of an ``--openapi`` import with
            benign values, and follow what the answers link to (spec 018). Active
            Mode only, and off by default: it writes to the target.
        max_post_submissions (int): Cap on the submissions per scan. Defaults
            to 25.
        openapi (str | None): A local ``.json`` path or an in-scope URL
            returning JSON — an OpenAPI 3.0 / 3.1 or Swagger 2.0 document
            whose operations seed the crawl and the injection pass (spec
            013). ``None`` (the default) disables the import.
        openapi_max_operations (int): Cap on the operations seeded from the
            import; the excess is a scan warning. Defaults to 150.
        har (str | None): A local ``.har`` file recorded in a browser or an
            intercepting proxy; its in-scope ``GET`` / ``POST`` requests seed the
            crawl and the injection pass like an ``--openapi`` import (spec 021).
            ``None`` (the default) disables the import.
        har_max_operations (int): Cap on the operations seeded from the HAR;
            the excess is a scan warning. Defaults to 150.
        max_duration_s (float): The most time a whole scan may take, in seconds. Past it no
            request is sent any more, every pass ends with what it has, and the report says
            so. ``0`` means no limit. Defaults to 14400 (4 hours).
    """

    mode: ScanMode = ScanMode.PASSIVE
    scope: Scope = Scope.HOST
    max_pages: int = 50
    follow_robots: bool = True
    submit_forms: bool = True
    submit_post_forms: bool = False
    max_post_submissions: int = Field(default=25, gt=0)
    openapi: str | None = None
    openapi_max_operations: int = 150
    har: str | None = None
    har_max_operations: int = Field(default=150, gt=0)
    max_duration_s: float = Field(default=14_400.0, ge=0)

    _openapi_userinfo = field_validator("openapi")(_refuse_userinfo)


class HttpSection(_Section):
    """
    The ``[http]`` table: transport tuning for the shared client.

    Attributes:
        concurrency (int): Maximum in-flight requests. Defaults to 8.
        delay_ms (int): Delay inserted between requests, in milliseconds.
            Defaults to 0.
        timeout_s (float): Per-request timeout, in seconds. Defaults to 15.0.
        user_agent (str): ``User-Agent`` header sent on every request. Defaults to
            ``WebVigil/<version> (+<project URL>)``, with the running version.
        verify_tls (bool): Verify the target's TLS certificate. Defaults to
            ``True``.
        max_body_bytes (int): The most of one response body that is read, after
            decompression; the rest is dropped and the scan warns. Bounds the memory a
            hostile or oversized response can take. Defaults to 10 MiB.
        total_timeout_s (float): The most time one request may take, from sending it to the
            last byte of the body, in seconds. ``timeout_s`` limits each connect, read and
            write on its own, so a server that sends a byte every few seconds never trips it
            and can hold a request (and a concurrency slot) open for a very long time; this
            bounds the total. A request that passes it is not retried and is counted in the
            "no response" warning. Defaults to 60.0.
    """

    concurrency: int = 8
    delay_ms: int = 0
    timeout_s: float = 15.0
    user_agent: str = DEFAULT_USER_AGENT
    verify_tls: bool = True
    max_body_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    total_timeout_s: float = Field(default=60.0, gt=0)


class ReportSection(_Section):
    """
    The ``[report]`` table: default output shape.

    Attributes:
        format (_Format): Report format. Defaults to ``"json"``, the canonical
            form every other reporter is derived from.
        output (str | None): Path to write the report to, or ``None`` for
            stdout.
        fail_on (_FailOn): Lowest severity that makes the process exit
            non-zero. Defaults to ``"none"``.
    """

    format: _Format = "json"
    output: str | None = None
    fail_on: _FailOn = "none"


class ActiveSection(_Section):
    """
    The ``[active]`` table: the Active-Mode authorization gate.

    Attributes:
        authorized_by (str): Required attestation naming who authorized the
            Active scan (a person, an engagement). The scan refuses to run
            Active Mode without it.
    """

    authorized_by: str


class LoginSection(_Section):
    """
    The ``[auth.login]`` table: an automated login (spec 019).

    The password is **not** a field: it comes from the environment variable named by
    ``password_env`` (or a prompt) and travels as ``Credentials``, outside the config, so
    dumping or merging a :class:`ScanConfig` can never leak it. A ``password`` key is
    rejected with a message that says so (RF-02).

    Attributes:
        url (str): The login page, in scope.
        username (str): The account name or e-mail to submit.
        password_env (str): Name of the environment variable that holds the password.
            Defaults to ``WEBVIGIL_LOGIN_PASSWORD``.
        username_field (str | None): Input name of the username field, when the nearest
            preceding text / e-mail input is the wrong guess. Defaults to ``None``.
        password_field (str | None): Input name of the password field. Defaults to ``None``.
        form_index (int | None): Which candidate form (0-based, among the ``POST`` forms
            with a password input) to submit. Defaults to ``None``.
        extra_fields (list[str]): Fixed ``name=value`` pairs added to the body (a tenant, a
            "remember me" box). Defaults to empty.
        logged_in_marker (str | None): Regular expression that matches the body of a
            logged-in page. Defaults to ``None``.
        logged_out_marker (str | None): Regular expression that matches the body of a
            logged-out page. Defaults to ``None``.
        check_url (str | None): An in-scope URL that answers differently when logged out.
            Defaults to ``None``.
        logout_url (str | None): The logout endpoint for the logout test (spec 020), requested
            with ``GET``. Without it the test looks for a logout link or form in the crawl.
            Defaults to ``None``.
        max_relogins (int): Re-authentications allowed per scan, failed ones included.
            Defaults to 3.
    """

    url: str
    username: str
    password_env: str = "WEBVIGIL_LOGIN_PASSWORD"
    username_field: str | None = None
    password_field: str | None = None
    form_index: int | None = Field(default=None, ge=0)
    extra_fields: list[str] = []
    logged_in_marker: str | None = None
    logged_out_marker: str | None = None
    check_url: str | None = None
    logout_url: str | None = None
    max_relogins: int = Field(default=3, ge=0, le=10)

    _url_userinfo = field_validator("url", "check_url", "logout_url")(_refuse_userinfo)

    @model_validator(mode="before")
    @classmethod
    def _no_password(cls, data: Any) -> Any:
        """
        Refuse a ``password`` key: a secret does not belong in a file that gets committed.

        Args:
            data (Any): The raw table.

        Returns:
            Any: ``data`` unchanged when it has no ``password`` key.

        Raises:
            ValueError: If the table has a ``password`` key.
        """
        if isinstance(data, dict) and "password" in data:
            raise ValueError(
                "the password never goes in the config file: put it in an environment "
                "variable and name it with password_env"
            )
        return data

    @field_validator("extra_fields")
    @classmethod
    def _check_extra(cls, raw: list[str]) -> list[str]:
        """
        Reject an extra field that is not a ``name=value`` pair.

        The message names the entry by its position, never by its text: a malformed entry
        may be a secret typed without its name.

        Args:
            raw (list[str]): The configured pairs.

        Returns:
            list[str]: ``raw`` unchanged when every entry is well formed.

        Raises:
            ValueError: If an entry has no ``=`` or an empty name.
        """
        for index, entry in enumerate(raw, start=1):
            name, sep, _value = entry.partition("=")
            if not sep or not name.strip():
                raise ValueError(f"invalid extra field #{index}: expected 'name=value'")
        return raw

    @field_validator("logged_in_marker", "logged_out_marker")
    @classmethod
    def _check_marker(cls, raw: str | None) -> str | None:
        """
        Reject a marker that is not a valid regular expression.

        Args:
            raw (str | None): The configured marker.

        Returns:
            str | None: ``raw`` unchanged when it compiles.

        Raises:
            ValueError: If the pattern does not compile.
        """
        if raw is not None:
            try:
                re.compile(raw)
            except re.error as exc:
                raise ValueError(f"invalid marker regular expression {raw!r}: {exc}") from exc
        return raw

    @property
    def extra_pairs(self) -> tuple[tuple[str, str], ...]:
        """
        Returns:
            tuple[tuple[str, str], ...]: One ``(name, value)`` per ``extra_fields`` entry; the
                value keeps any ``=`` after the first.
        """
        parts = (entry.partition("=") for entry in self.extra_fields)
        return tuple((name.strip(), value) for name, _sep, value in parts)


class AuthSection(_Section):
    """
    Static credentials for an authenticated scan (spec 007, spec 013).

    Each ``cookies`` entry is given as a ``name=value`` string; each ``headers`` entry as a
    ``Name: Value`` string (a bearer token, an API key, a tenant header — spec 013). Both are
    held as :class:`~webvigil.core.secrets.Secret` values that carry their name (spec 024,
    ADR-2), so printing the configuration or dumping it in JSON mode never shows a value.
    :class:`~webvigil.http.client.HttpClient` attaches both to requests whose host is the
    target host and to no other, and no cookie or header ever reaches a report, a log line, or
    the scan metadata (RF-01, RF-02, spec 013 RF-03, RF-04).

    Attributes:
        cookies (list[Secret]): One ``COOKIE`` secret per entry, named. The name and the value
            are kept as written around the ``=``, so the ``Cookie`` header is what the entries
            say. Defaults to empty (an unauthenticated scan).
        headers (list[Secret]): One ``HEADER`` secret per entry, named, with the name and the
            value stripped. Defaults to empty. ``Host`` and ``Content-Length`` are rejected —
            the transport computes them.
        login (LoginSection | None): An automated login (spec 019). Defaults
            to ``None``.
    """

    cookies: list[Secret] = []
    headers: list[Secret] = []
    login: LoginSection | None = None

    @field_validator("cookies", mode="before")
    @classmethod
    def _parse_cookies(cls, raw: Any) -> Any:
        """
        Turn each ``name=value`` entry into a named secret, and reject a malformed one.

        The message names the entry by its position, never by its text: a malformed entry
        is often the session value pasted without its name. A secret passes unchanged (a
        configuration validated again), and an input that is not a list is left to the field's
        own type error.

        Args:
            raw (Any): The configured cookie entries.

        Returns:
            Any: One secret per entry, or ``raw`` itself when it is not a list.

        Raises:
            ValueError: If an entry is not a string, has no ``=`` or has an empty name.
        """
        if not isinstance(raw, list | tuple):
            return raw
        parsed: list[Secret] = []
        for index, entry in enumerate(raw, start=1):
            if isinstance(entry, Secret):
                parsed.append(entry)
                continue
            name, sep, value = (
                entry.strip().partition("=") if isinstance(entry, str) else ("", "", "")
            )
            if not sep or not name.strip():
                raise ValueError(f"invalid cookie #{index}: expected 'name=value'")
            parsed.append(Secret(value, kind=SecretKind.COOKIE, name=name))
        return parsed

    @field_validator("headers", mode="before")
    @classmethod
    def _parse_headers(cls, raw: Any) -> Any:
        """
        Turn each ``Name: Value`` entry into a named secret; reject a malformed or reserved one.

        The value may be empty and may itself contain ``:`` (a URL, a
        timestamp); only the name — everything before the first ``:`` — is
        constrained. ``Host`` and ``Content-Length`` are computed by the
        transport and a user override would corrupt the request. A malformed entry is named
        by its position, never by its text (it may be a bare token); a reserved name is named,
        since a header name is no secret. A secret passes unchanged.

        Args:
            raw (Any): The configured header entries.

        Returns:
            Any: One secret per entry, or ``raw`` itself when it is not a list.

        Raises:
            ValueError: If an entry is not a string, has no ``:``, has an empty name, or names a
                reserved header.
        """
        if not isinstance(raw, list | tuple):
            return raw
        parsed: list[Secret] = []
        for index, entry in enumerate(raw, start=1):
            if isinstance(entry, Secret):
                parsed.append(entry)
                continue
            name, sep, value = entry.partition(":") if isinstance(entry, str) else ("", "", "")
            if not sep or not name.strip():
                raise ValueError(f"invalid header #{index}: expected 'Name: Value'")
            if name.strip().lower() in {"host", "content-length"}:
                raise ValueError(
                    f"header {name.strip()!r} is computed by the transport and cannot be set"
                )
            parsed.append(Secret(value.strip(), kind=SecretKind.HEADER, name=name.strip()))
        return parsed

    @property
    def configured(self) -> bool:
        """
        Returns:
            bool: ``True`` when any credential is configured — a cookie, a header or a login.
        """
        return bool(self.cookies or self.headers or self.login)

    @property
    def has_session(self) -> bool:
        """
        Returns:
            bool: ``True`` when the scan carries a session cookie — a configured cookie or
                a login (which establishes one).
        """
        return bool(self.cookies or self.login)

    @property
    def header_pairs(self) -> tuple[tuple[str, Secret], ...]:
        """
        Returns:
            tuple[tuple[str, Secret], ...]: One ``(name, value)`` per ``headers`` entry; the
                value keeps any ``:`` after the first.
        """
        return tuple((header.name or "", header) for header in self.headers)


class ChecksSection(_Section):
    """
    The ``[checks]`` table: check selection.

    Attributes:
        disabled (list[str]): Check ids to skip. Unknown ids raise a scan
            warning rather than an error. Defaults to empty.
    """

    disabled: list[str] = []


class DisclosureSection(_Section):
    """
    Information-disclosure probing (spec 005). Opt-in, GET-only, unrelated to Active Mode.

    Attributes:
        probe (bool): Probe a curated catalogue of sensitive paths (``.git``,
            ``.env``, backups, debug endpoints). Defaults to ``False``.
    """

    probe: bool = False


class InjectionSection(_Section):
    """
    Active-injection tuning (spec 006, spec 008). Only consulted on an Active scan.

    Attributes:
        request_budget (int): Total crafted requests the injection pass may
            spend. Defaults to 650 (raised from 500 in spec 011 and 600 in
            spec 014, each of which added detector families).
        max_injection_points (int): Cap on enumerated injection points.
            Defaults to 200.
        time_based_sqli (bool): Send time-delay SQLi payloads. Defaults to
            ``True``.
        time_based_cmdi (bool): Send time-delay OS-command-injection payloads
            (spec 011). Slower; shares the time sub-budget with ``time_based_sqli``.
            Defaults to ``True``.
        time_based_delay_s (int): Delay a positive time-based SQLi or command-injection
            payload should induce, in seconds; at least 2. Defaults to 5.
        stored_xss (bool): Run the opt-in stored/persistent-XSS pass. Off by
            default: the pass submits marker payloads the target stores and
            does not remove them (see ``docs/active-injection.md``).
        xxe (bool): Run the opt-in XXE step (spec 012) — re-send each POST
            point's body as XML with an external-entity payload. Off by
            default: it rewrites the request body and most endpoints reject it.
        file_upload (bool): Run the opt-in file-upload pass (spec 014) — upload
            benign marker files through discovered upload forms and fetch them
            back. Off by default: it writes files the target stores and WebVigil
            cannot reliably delete (like ``stored_xss``).
        upload_budget (int): Total requests the file-upload pass may spend.
            Defaults to 80.
        csrf_confirm (bool): Run the opt-in active CSRF confirmation pass
            (spec 017) — submit each candidate form as a control and as
            cross-site-shaped replays without a valid token. Off by default: it
            writes to the target (up to three submissions per form).
        envelope_url_sample (int): Cap on the pages the request-envelope pass
            (spec 012) re-requests with a poisoned Host / an OPTIONS probe.
            Defaults to 15.
        envelope_budget (int): Total requests the request-envelope pass may
            spend. Defaults to 120.
    """

    request_budget: int = 650
    max_injection_points: int = 200
    time_based_sqli: bool = True
    time_based_cmdi: bool = True
    # A time-based hit needs `delay - 1` seconds over the floor: below two seconds that margin is
    # zero or negative, and a target that never waits would look injectable.
    time_based_delay_s: int = Field(default=5, ge=2)
    stored_xss: bool = False
    xxe: bool = False
    file_upload: bool = False
    upload_budget: int = 80
    csrf_confirm: bool = False
    envelope_url_sample: int = 15
    envelope_budget: int = 120


class DepsSection(_Section):
    """
    Dependency-fingerprint tuning (spec 004, spec 010).

    ``osv_online`` is the only option that makes the engine reach a host other
    than the target: with it on, the names and versions of the client-side
    libraries the scan detected are sent to ``osv_base_url`` (OSV.dev) for a
    known-vulnerability lookup that augments the vendored, offline Retire.js
    match. Off by default; see ``docs/dependency-fingerprinting.md``.

    Attributes:
        osv_online (bool): Enable the OSV.dev lookup. Defaults to ``False``.
        osv_timeout_s (float): Per-request timeout for the OSV calls, in
            seconds. Defaults to 10.0.
        osv_base_url (str): Base URL of the OSV.dev API.
    """

    osv_online: bool = False
    osv_timeout_s: float = 10.0
    osv_base_url: str = "https://api.osv.dev"

    _osv_userinfo = field_validator("osv_base_url")(_refuse_userinfo)


class SessionSection(_Section):
    """
    The ``[session]`` table: the session-security checks (spec 020).

    ``sample_ids`` sends ``sample_count`` anonymous ``GET`` requests of the entry URL (no cookie,
    no carried state) to judge the ids the target issues; it is ``GET``-only, so it is allowed in
    any mode. ``test_logout`` logs out and replays the old session, which ends the session the
    scan used, so it needs Active Mode and a login and runs last.

    Attributes:
        sample_ids (bool): Sample fresh anonymous session ids. Defaults to ``False``.
        sample_count (int): How many anonymous visits to sample, 3 to 20. Defaults to 10.
        test_logout (bool): Test that a logout invalidates the session. Defaults to
            ``False``.
    """

    sample_ids: bool = False
    sample_count: int = Field(default=10, ge=3, le=20)
    test_logout: bool = False


def read_toml(path: str | Path) -> dict[str, Any]:
    """
    Read a config file, naming it only in the form an error may repeat.

    Args:
        path (str | Path): The value given as the config file.

    Returns:
        dict[str, Any]: The parsed TOML.

    Raises:
        ConfigError: If the file is missing, cannot be read or is not valid TOML.
    """
    file = Path(path)
    shown = display_path(str(file))  # a URL typed without its scheme reads as a path
    try:
        if not file.is_file():
            raise ConfigError(f"config file not found: {shown}")
        return tomllib.loads(file.read_text("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {shown}: {exc}") from exc
    except (OSError, UnicodeDecodeError, RecursionError) as exc:
        # the text of an ``OSError`` quotes the path, so it is not chained either
        raise ConfigError(f"could not read {shown}: {type(exc).__name__}") from None


class ScanConfig(_Section):
    """
    The whole configuration for one scan.

    Attributes:
        scan (ScanSection): Crawl breadth and politeness.
        http (HttpSection): Transport tuning.
        report (ReportSection): Default output shape.
        active (ActiveSection | None): Active-Mode authorization, or ``None``.
        auth (AuthSection): Static credentials for an authenticated scan.
        checks (ChecksSection): Check selection.
        disclosure (DisclosureSection): Information-disclosure probing.
        injection (InjectionSection): Active-injection tuning.
        deps (DepsSection): Dependency-fingerprint tuning.
        session (SessionSection): The session-security checks (spec 020).
        web (dict[str, Any] | None): The Web API's ``[web]`` table, accepted so one
            ``webvigil.toml`` serves both tools and kept empty: ``{}`` when the file has it,
            ``None`` otherwise. ``webvigil.api`` reads the table from the file into its own
            strict ``WebConfig``. Section-level typos elsewhere are still hard errors.
    """

    scan: ScanSection = ScanSection()
    http: HttpSection = HttpSection()
    report: ReportSection = ReportSection()
    active: ActiveSection | None = None
    auth: AuthSection = AuthSection()
    checks: ChecksSection = ChecksSection()
    disclosure: DisclosureSection = DisclosureSection()
    injection: InjectionSection = InjectionSection()
    deps: DepsSection = DepsSection()
    session: SessionSection = SessionSection()
    web: dict[str, Any] | None = None

    @field_validator("web", mode="before")
    @classmethod
    def _drop_web(cls, raw: Any) -> Any:
        """
        Accept the Web API's ``[web]`` table and keep none of its values (spec 024, RF-06).

        The table holds the Web API's ``session_secret``, which the scanner has no use for;
        kept here, it would ride along in every dump and copy of the scan configuration.

        Args:
            raw (Any): The ``[web]`` table, or ``None``.

        Returns:
            Any: ``{}`` for a table, otherwise ``raw`` (left to the field's type check).
        """
        return {} if isinstance(raw, Mapping) else raw

    @classmethod
    def load(cls, path: str | Path | None) -> ScanConfig:
        """
        Load a config from a TOML file, or return defaults when ``path`` is ``None``.

        Args:
            path (str | Path | None): Path to a ``webvigil.toml``, or ``None``
                to use the model defaults.

        Returns:
            ScanConfig: The validated configuration.

        Raises:
            ConfigError: If the file is missing, is not valid TOML, or fails
                model validation.
        """
        if path is None:
            return cls()
        return cls.model_validate_or_raise(read_toml(path))

    @classmethod
    def model_validate_or_raise(cls, data: dict[str, Any]) -> ScanConfig:
        """
        Validate a raw config mapping, translating pydantic errors to :class:`ConfigError`.

        Args:
            data (dict[str, Any]): The parsed TOML mapping.

        Returns:
            ScanConfig: The validated configuration.

        Raises:
            ConfigError: If ``data`` fails model validation. The message carries each
                field's location and reason, never the value given
                (:func:`describe_validation_error`).
        """
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise ConfigError(describe_validation_error(exc)) from None

    def with_overrides(self, **sections: dict[str, Any]) -> ScanConfig:
        """
        Return a copy with the given per-section overrides deep-merged on top.

        Only keys the caller actually passes are applied, so unset CLI flags
        never clobber file values.

        Args:
            **sections (dict[str, Any]): Maps a section name (``scan``,
                ``http``, ``report``, ``active``, ``auth``, ``checks``,
                ``disclosure``, ``injection``, ``deps``, ``session``) to a dict of the
                fields to override. ``scan`` covers spec 013's ``openapi`` and
                spec 021's ``har``;
                ``auth`` covers spec 013's ``headers``; ``injection`` covers
                spec 006 tuning plus spec 008's ``stored_xss``, spec 011's
                ``time_based_cmdi``, spec 012's ``xxe`` / ``envelope_*``, and
                spec 014's ``file_upload``; ``deps`` covers spec 010's
                ``osv_online``.

        Returns:
            ScanConfig: A new, validated configuration.

        Raises:
            ConfigError: If the merged result fails model validation.
        """
        merged = self.model_dump()
        for name, values in sections.items():
            if not values:
                continue
            current = merged.get(name) or {}
            merged[name] = {**current, **values}
        return self.model_validate_or_raise(merged)


def describe_validation_error(exc: ValidationError) -> str:
    """
    Render a validation failure without the values that failed.

    ``str(exc)`` would print pydantic's ``input_value``: the whole ``[auth]`` table with its
    cookies and headers, or the ``password`` a user put in ``[auth.login]``, on a terminal or in
    a CI log.

    Args:
        exc (ValidationError): The failure.

    Returns:
        str: One ``location: reason`` line per error, under a count.
    """
    lines = [
        f"  {'.'.join(str(part) for part in error['loc']) or 'config'}: {error['msg']}"
        for error in exc.errors(include_url=False, include_context=False, include_input=False)
    ]
    count = len(lines)
    head = f"{count} invalid setting{'' if count == 1 else 's'} in the configuration"
    return "\n".join([head, *lines])
