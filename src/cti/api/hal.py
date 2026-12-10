"""HAL (application/hal+json) helpers — the single response format of the API.

HATEOAS rules enforced here (architecture doc, section 9):
- GET / is the entry point and returns the starting links;
- every resource carries _links with at least self, plus related links and
  possible actions (with their HTTP method when it is not GET);
- clients never build URLs themselves, they only follow _links;
- related resources are embedded in _embedded when the client needs them;
- errors share one shape: {"error": {"status", "code", "message"}};
- uniform query conventions: limit/offset (pagination, next/prev links),
  sort=<field> or sort=-<field>, fields=a,b,c (partial fields).
"""

from __future__ import annotations

import json

from fastapi.responses import JSONResponse
from starlette.requests import Request

HAL_MEDIA_TYPE = "application/hal+json"


class HALResponse(JSONResponse):
    """JSON response served as application/hal+json (HAL is JSON).

    Routed handlers return HALResponse directly (not a plain dict), so FastAPI's
    jsonable_encoder does not run: serialize datetimes as ISO strings here.
    """

    media_type = HAL_MEDIA_TYPE

    def render(self, content) -> bytes:
        return json.dumps(
            content, default=str, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")


def link(href: str, method: str | None = None, title: str | None = None) -> dict:
    """A HAL link object; actions carry their HTTP method explicitly."""
    out: dict = {"href": href}
    if method:
        out["method"] = method.upper()
    if title:
        out["title"] = title
    return out


def self_link(request: Request) -> dict:
    return link(str(request.url))


def resource(data: dict, links: dict, embedded: dict | None = None) -> dict:
    """A HAL resource: data fields + _links (+ optional _embedded)."""
    body = {**data, "_links": links}
    if embedded:
        body["_embedded"] = embedded
    return body


def collection_body(
    embedded_name: str, items: list[dict], links: dict, page: dict | None = None
) -> dict:
    body: dict = {"_links": links, "_embedded": {embedded_name: items}}
    if page is not None:
        body["page"] = page
    return body


def error_body(status: int, code: str, message: str) -> dict:
    """Uniform error shape for every API error."""
    return {"error": {"status": status, "code": code, "message": message}}


def page_links(request: Request, total: int, limit: int, offset: int) -> dict:
    """self + next/prev links for a paginated collection (uniform limit/offset)."""
    links: dict = {"self": self_link(request)}
    if offset + limit < total:
        links["next"] = link(
            str(request.url.include_query_params(limit=limit, offset=offset + limit))
        )
    if offset > 0:
        links["prev"] = link(
            str(request.url.include_query_params(limit=limit, offset=max(0, offset - limit)))
        )
    return links


def page_info(total: int, limit: int, offset: int) -> dict:
    return {"total": total, "limit": limit, "offset": offset}


def apply_sort_fields(items: list[dict], sort: str | None, fields: str | None) -> list[dict]:
    """Uniform sort / partial-fields conventions applied on serialized items.

    sort: "<field>" ascending, "- <field>" (i.e. "-<field>") descending.
    fields: comma-separated list of fields to keep (_links is always kept).
    """
    out = list(items)
    if sort:
        key = sort[1:] if sort.startswith("-") else sort
        reverse = sort.startswith("-")
        out = sorted(out, key=lambda d: (d.get(key) is None, d.get(key)), reverse=reverse)
    if fields:
        wanted = {f.strip() for f in fields.split(",") if f.strip()}
        out = [
            {k: v for k, v in d.items() if k in wanted or k in ("_links", "_embedded")}
            for d in out
        ]
    return out
