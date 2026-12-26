import asyncio
import json
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp import __version__
from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import GUI_ONLY_TOOLS, create_server


def test_extension_version_matches_package():
    root = Path(__file__).resolve().parent.parent
    properties = (root / "extension" / "extension.properties").read_text().splitlines()
    assert f"name=@extname@ {__version__}" in properties
    assert "version=@extversion@" in properties
    backend = (root / "extension" / "src" / "main" / "java" / "com" / "lauriewired"
               / "ghidramcp" / "http" / "BackendHttpServer.java").read_text()
    assert f'public static final String VERSION = "{__version__}";' in backend


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


@pytest.mark.parametrize("capabilities", [None, {"gui_context"}])
def test_gui_tools_registered_when_available_or_unknown(capabilities):
    names = tool_names(create_server(GhidraBackend(), capabilities=capabilities))
    assert set(GUI_ONLY_TOOLS) <= names


def test_gui_tools_hidden_in_headless():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not set(GUI_ONLY_TOOLS) & names
    assert {"get_program_info", "read_memory", "get_function_calls", "list_functions"} <= names


def test_backend_error_becomes_tool_error(fake_backend):
    fake_backend.fail("/decompile", 409, "AMBIGUOUS_NAME", "'f' matches 2 functions")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="AMBIGUOUS_NAME"):
        asyncio.run(mcp.call_tool("decompile_function", {"name": "f"}))


def test_structured_result_is_passed_through(fake_backend):
    page = {"items": [{"name": "main", "address": "00401000"}], "offset": 0, "limit": 100,
            "total": 1, "has_more": False}
    fake_backend.ok("/functions", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_functions", filter="ma") == page
    assert fake_backend.requests[-1][2]["filter"] == "ma"


def test_list_methods_is_alias_returning_names(fake_backend):
    fake_backend.ok("/functions", {"items": [{"name": "a", "address": "1"}, {"name": "b", "address": "2"}],
                                   "offset": 0, "limit": 100, "total": 2, "has_more": False})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_methods") == {"result": ["a", "b"]}


def test_rename_variable_requires_function_identity():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("rename_variable", {"old_name": "a", "new_name": "b"}))


def test_creation_tools_forward_requests_and_results(fake_backend):
    function = {"name": "entry", "address": "00401000"}
    structure = {"name": "Item", "category": "/types", "length": 4, "fields": []}
    fake_backend.ok("/create_function", function)
    fake_backend.ok("/create_structure", structure)
    mcp = create_server(GhidraBackend(fake_backend.url), capabilities=set())
    assert {"create_function", "create_structure", "decompile_function_by_address"} <= tool_names(mcp)
    assert call(mcp, "create_function", address="00401000", name="entry") == function
    assert fake_backend.requests[-1] == ("POST", "/create_function", {"address": "00401000", "name": "entry"})
    fields = [{"name": "value", "type": "int"}]
    assert call(mcp, "create_structure", name="Item", category="/types", fields=fields) == structure
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/create_structure")
    assert params["name"] == "Item" and params["category"] == "/types"
    assert json.loads(params["fields"]) == fields
    call(mcp, "create_function", address="00401000")
    assert fake_backend.requests[-1][2] == {"address": "00401000"}


def test_creation_backend_errors_are_tool_errors(fake_backend):
    fake_backend.fail("/create_structure", 409, "NAME_CONFLICT", "already exists")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="NAME_CONFLICT"):
        asyncio.run(mcp.call_tool("create_structure", {"name": "Item", "fields": []}))
