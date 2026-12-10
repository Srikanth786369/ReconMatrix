"""Pure content extractors feeding the recursive crawler."""

from __future__ import annotations

from reconmatrix.application.services import link_extraction as lx


def _urls(links: list[lx.Link]) -> set[str]:
    return {link.url for link in links}


def test_html_links_absolutized_and_filtered() -> None:
    body = (
        '<a href="/a">x</a><a href="https://ex.com/b">y</a>'
        '<link rel="canonical" href="https://ex.com/c">'
        '<script src="app.js"></script><form action="/submit"></form>'
        '<a href="#frag">f</a><a href="mailto:x@ex.com">m</a><a href="javascript:void(0)">j</a>'
        '<img srcset="/s1.png 1x, /s2.png 2x">'
        '<meta http-equiv="refresh" content="3;url=/next">'
    )
    urls = _urls(list(lx.extract_html("https://ex.com/dir/", body)))
    assert "https://ex.com/a" in urls
    assert "https://ex.com/b" in urls
    assert "https://ex.com/c" in urls
    assert "https://ex.com/dir/app.js" in urls
    assert "https://ex.com/submit" in urls
    assert "https://ex.com/s1.png" in urls and "https://ex.com/s2.png" in urls
    assert "https://ex.com/next" in urls
    # fragments, mailto, javascript: are never followed
    assert not any("mailto" in u or "javascript" in u or "#frag" in u for u in urls)


def test_js_imports_and_fetch_targets_but_not_bare_modules() -> None:
    body = (
        'import a from "/mod/a.js"; import("/dyn.js"); require("./rel.js");'
        'import React from "react";'  # bare module → skipped
        'fetch("/api/v1/x"); axios.get("https://ex.com/api/v2/y");'
    )
    urls = _urls(list(lx.extract_js("https://ex.com/app.js", body)))
    assert "https://ex.com/mod/a.js" in urls
    assert "https://ex.com/dyn.js" in urls
    assert "https://ex.com/rel.js" in urls
    assert "https://ex.com/api/v1/x" in urls
    assert "https://ex.com/api/v2/y" in urls
    assert not any(u.endswith("react") for u in urls)


def test_css_and_xml_and_sourcemap() -> None:
    css = '@import "/base.css"; .a{background:url("/img/bg.png")}'
    assert _urls(list(lx.extract_css("https://ex.com/s.css", css))) == {
        "https://ex.com/base.css", "https://ex.com/img/bg.png"
    }
    sitemap = "<urlset><url><loc>https://ex.com/p1</loc></url><url><loc>https://ex.com/p2</loc></url></urlset>"
    assert _urls(list(lx.extract_xml("https://ex.com/sitemap.xml", sitemap))) == {
        "https://ex.com/p1", "https://ex.com/p2"
    }
    smap = '{"version":3,"sourceRoot":"/src/","sources":["a.js","b.js"]}'
    links, _ = lx.extract_json("https://ex.com/app.js.map", smap)
    assert _urls(links) == {"https://ex.com/src/a.js", "https://ex.com/src/b.js"}


def test_openapi_3_parsed_into_endpoints() -> None:
    spec = """{
      "openapi":"3.0.1",
      "servers":[{"url":"https://api.ex.com/v1"}],
      "security":[{"bearer":[]}],
      "paths":{
        "/pets":{"parameters":[{"name":"page"}],
                 "get":{"parameters":[{"name":"limit"}]},
                 "post":{}},
        "/pets/{id}":{"get":{}}
      }
    }"""
    _links, endpoints = lx.extract_json("https://api.ex.com/openapi.json", spec)
    by = {(e.method, e.endpoint): e for e in endpoints}
    assert ("GET", "https://api.ex.com/v1/pets") in by
    assert ("POST", "https://api.ex.com/v1/pets") in by
    assert ("GET", "https://api.ex.com/v1/pets/{id}") in by
    get_pets = by[("GET", "https://api.ex.com/v1/pets")]
    assert set(get_pets.parameters) == {"page", "limit"}  # path + operation params merged
    assert get_pets.auth_indicator is True  # global security
    assert get_pets.api_type == "OpenAPI" and get_pets.spec_version == "3.0.1"


def test_swagger_2_host_and_basepath() -> None:
    spec = (
        '{"swagger":"2.0","host":"api.ex.com","basePath":"/v2",'
        '"schemes":["https"],"paths":{"/u":{"get":{}}}}'
    )
    _links, endpoints = lx.extract_json("https://ex.com/swagger.json", spec)
    assert endpoints[0].endpoint == "https://api.ex.com/v2/u"
    assert endpoints[0].api_type == "Swagger"


def test_graphql_detection() -> None:
    assert lx.looks_like_graphql("https://ex.com/graphql")
    assert lx.looks_like_graphql("https://ex.com/api/graphql")
    assert not lx.looks_like_graphql("https://ex.com/graphql-docs/readme")
    assert not lx.looks_like_graphql("https://ex.com/users")


def test_kind_for_uses_content_type_then_extension() -> None:
    assert lx.kind_for("text/html; charset=utf-8", "https://x/") == "html"
    assert lx.kind_for("text/plain", "https://x/app.js") == "js"
    assert lx.kind_for(None, "https://x/data.json") == "json"
    assert lx.kind_for("application/xml", "https://x/feed") == "xml"
    assert lx.kind_for("text/plain", "https://x/page") == "other"
