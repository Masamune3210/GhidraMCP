import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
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


def call(mcp, tool, /, **args):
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


def test_alternate_decompilation_forwarding(fake_backend):
    result = {"function": {"name": "f", "address": "1000"}, "code": "return 1;",
              "truncated": False, "mode": "thumb"}
    fake_backend.ok("/decompile_with_mode", result)
    fake_backend.ok("/health", {"capabilities": ["program_target"]})
    fake_backend.ok("/target/decompile_with_mode", result)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "decompile_function_with_mode", address="1000", mode="thumb") == result
    assert fake_backend.requests[-1] == ("GET", "/decompile_with_mode", {"address": "1000", "mode": "thumb"})
    assert call(mcp, "call_tool_for_program", program="/other", tool="decompile_function_with_mode",
                arguments={"address": "1000", "mode": "thumb"}) == result
    assert fake_backend.requests[-1] == ("GET", "/target/decompile_with_mode",
                                         {"address": "1000", "mode": "thumb", "program": "/other"})
    with pytest.raises(ToolError):
        call(mcp, "decompile_function_with_mode", address="1000", mode="invalid")


@pytest.mark.parametrize("code", ["UNKNOWN_ENDPOINT", "UNSUPPORTED", "OPERATION_FAILED"])
def test_alternate_decompilation_reports_backend_errors(fake_backend, code):
    fake_backend.fail("/decompile_with_mode", 404 if code == "UNKNOWN_ENDPOINT" else 501,
                      code, "Alternate mode unavailable")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match=code):
        call(mcp, "decompile_function_with_mode", address="1000", mode="thumb")
    assert [request[1] for request in fake_backend.requests] == ["/decompile_with_mode"]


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


def test_create_data_forwarding(fake_backend):
    result = {"address": "1000", "end": "100f", "type": "int[4]", "length": 16, "components": 4}
    fake_backend.ok("/create_data", result)
    mcp = create_server(GhidraBackend(fake_backend.url), capabilities=set())
    assert call(mcp, "create_data", address="1000", type="int", count=4) == result
    assert fake_backend.requests[-1] == ("POST", "/create_data",
                                         {"address": "1000", "type": "int", "count": "4"})
    call(mcp, "create_data", address="1000", type="Item", clear_existing=True)
    assert fake_backend.requests[-1][2] == {"address": "1000", "type": "Item", "clear_existing": "true"}


def test_creation_backend_errors_are_tool_errors(fake_backend):
    fake_backend.fail("/create_structure", 409, "NAME_CONFLICT", "already exists")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="NAME_CONFLICT"):
        asyncio.run(mcp.call_tool("create_structure", {"name": "Item", "fields": []}))


def test_program_discovery_and_targeted_reads_and_writes(fake_backend):
    programs = [{"name": "a", "project_path": "/one/a", "is_current": True},
                {"name": "a", "project_path": "/two/a", "is_current": False}]
    fake_backend.ok("/programs", programs)
    fake_backend.ok("/health", {"capabilities": ["program_target"]})
    fake_backend.ok("/functions", {"items": [{"name": "main"}]})
    fake_backend.ok("/target/functions", {"items": [{"name": "main"}]})
    fake_backend.ok("/target/rename_data", {"new_name": "label"})
    mcp = create_server(GhidraBackend(fake_backend.url))

    assert call(mcp, "list_open_programs") == {"result": programs}
    result = call(mcp, "call_tool_for_program", program="/two/a", tool="list_methods", arguments={})
    assert result == {"result": ["main"]}
    assert fake_backend.requests[-1] == ("GET", "/target/functions", {"offset": "0", "limit": "100", "program": "/two/a"})
    result = call(mcp, "call_tool_for_program", program="/one/a", tool="rename_data",
                  arguments={"address": "0x10", "new_name": "label"})
    assert result == {"new_name": "label"}
    assert fake_backend.requests[-1] == ("POST", "/target/rename_data", {"address": "0x10", "new_name": "label", "program": "/one/a"})
    call(mcp, "list_methods")
    assert "program" not in fake_backend.requests[-1][2]


def test_targeting_rejects_old_backend_without_touching_program(fake_backend):
    fake_backend.ok("/health", {"capabilities": ["gui_context"]})
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="UNSUPPORTED"):
        call(mcp, "call_tool_for_program", program="/other", tool="rename_data",
             arguments={"address": "0x10", "new_name": "x"})
    assert [r[1] for r in fake_backend.requests] == ["/health"]


@pytest.mark.parametrize("tool", ["get_current_address", "get_current_function", "list_open_programs",
                                  "call_tool_for_program", "nonexistent"])
def test_targeting_rejects_invalid_tools(fake_backend, tool):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        call(mcp, "call_tool_for_program", program="/other", tool=tool, arguments={})
    assert fake_backend.requests == []


def test_targeting_failure_does_not_change_default(fake_backend):
    fake_backend.ok("/health", {"capabilities": ["program_target"]})
    fake_backend.fail("/target/function", 404, "NOT_FOUND", "Program was closed")
    fake_backend.ok("/program_info", {"name": "current"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="NOT_FOUND"):
        call(mcp, "call_tool_for_program", program="/closed", tool="get_function_by_address",
             arguments={"address": "0x10"})
    assert call(mcp, "get_program_info") == {"name": "current"}
    assert fake_backend.requests[-1] == ("GET", "/program_info", {})


def test_target_route_cannot_fall_back_after_backend_replacement(fake_backend):
    fake_backend.ok("/health", {"capabilities": ["program_target"]})
    fake_backend.ok("/rename_data", {"new_name": "wrong program"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="UNKNOWN_ENDPOINT"):
        call(mcp, "call_tool_for_program", program="/other", tool="rename_data",
             arguments={"address": "0x10", "new_name": "x"})
    assert [r[1] for r in fake_backend.requests] == ["/health", "/target/rename_data"]


def test_parallel_targets_are_isolated(fake_backend):
    fake_backend.ok("/health", {"capabilities": ["program_target"]})
    fake_backend.routes["/target/program_info"] = (
        200, lambda params: {"success": True, "data": {"path": params["program"]}}
    )
    mcp = create_server(GhidraBackend(fake_backend.url))
    paths = [f"/program-{i}" for i in range(10)]
    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(
            lambda path: call(mcp, "call_tool_for_program", program=path,
                              tool="get_program_info", arguments={}), paths
        ))
    assert results == [{"path": path} for path in paths]
